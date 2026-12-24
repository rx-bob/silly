#!/usr/bin/env python3
"""Live wire verification for Rank 52 on-the-fly response compression."""

from __future__ import annotations

import gzip
import http.client
import http.server
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/standalone/fixture_support"))
import directives as directives_fixture


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen[bytes] | None = None, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"server exited early ({proc.returncode}): {err.decode(errors='replace')} {out.decode(errors='replace')}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def build_server(work: Path) -> Path:
    binary = work / "silly-server"
    env = os.environ.copy()
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank52-impl-goose")
    subprocess.run(
        ["goose", "build", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def req(port: int, method: str, path: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers=headers)
    resp = conn.getresponse()
    body = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    status = resp.status
    conn.close()
    return status, hdrs, body


def req_h2(port: int, path: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    cmd = ["curl", "-sS", "--http2-prior-knowledge", "-D", "-", "-o", "-"]
    for k, v in headers.items():
        cmd.extend(["-H", f"{k}: {v}"])
    cmd.append(f"http://127.0.0.1:{port}{path}")
    raw = subprocess.check_output(cmd, timeout=5)
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    head_bytes, body = raw.split(sep, 1)
    head_lines = head_bytes.decode("latin1").splitlines()
    status = int(head_lines[0].split()[1])
    hdrs: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, body


def decompress_body(encoding: str, data: bytes) -> bytes:
    if encoding == "gzip":
        return gzip.decompress(data)
    if encoding == "br":
        return subprocess.check_output(["brotli", "-d", "-c"], input=data, timeout=5)
    if encoding == "zstd":
        return subprocess.check_output(["zstd", "-d", "-c"], input=data, timeout=5)
    raise AssertionError(f"unsupported encoding: {encoding}")


class UpstreamHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        if self.path == "/plain.json":
            payload = (b'{"ok":true,"msg":"hello compression world"} ' * 40).strip()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/pre.json":
            raw = (b'{"precompressed":true,"data":"abc"} ' * 40).strip()
            gz = gzip.compress(raw)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(gz)))
            self.end_headers()
            self.wfile.write(gz)
        elif self.path == "/notransform.json":
            payload = (b'{"nt":true,"data":"xyz"} ' * 40).strip()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-transform")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/hint-on.png":
            payload = b"\x89PNG\r\n\x1a\n" + (b"compressible-png-bytes-" * 40)
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("X-Compress-Hint", "on")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/hint-off.json":
            payload = (b'{"hint":"off","msg":"stay uncompressed"} ' * 40).strip()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Compress-Hint", "off")
            self.send_header("ETag", '"up-strong"')
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/hint-gzip.json":
            payload = (b'{"hint":"gzip","msg":"force gzip"} ' * 40).strip()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Compress-Hint", "gzip")
            self.send_header("ETag", 'W/"up-weak"')
            self.send_header("Vary", "*")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/srpc":
            payload = (b"silly-rpc-frame-payload-" * 40)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-silly-rpc; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/plain.txt":
            payload = (b"plain-text-proxy-payload-" * 40)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()


def slow_reader_http1(port: int, path: str, host: str) -> bytes:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    conn.connect()
    conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    conn.request("GET", path, headers={"Host": host, "Accept-Encoding": "gzip", "Connection": "close"})
    resp = conn.getresponse()
    assert resp.status == 200, f"unexpected status: {resp.status}"
    chunks = []
    while True:
        data = resp.read(1024)
        if not data:
            break
        chunks.append(data)
        time.sleep(0.001)
    conn.close()
    return gzip.decompress(b"".join(chunks))


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        binary = build_server(work)

        # 1. --list-directives parity
        out = subprocess.check_output([str(binary), "--list-directives"], text=True).strip().splitlines()
        assert out == directives_fixture.expected_directives(), "directive list mismatch"
        print("1. --list-directives parity: OK")

        # 2. --mode=test rejections
        docroot = work / "www"
        docroot.mkdir(parents=True)
        bad_cases = [
            ("bad_q", "compress:\n  gzip:\n    quality: 99"),
            ("unknown_key", "compress:\n  unknown_codec: ON"),
            ("neg_min_size", "compress-minimum-size: -1"),
            ("bad_shape", "compress:\n  - ON"),
        ]
        for bad_name, bad_val in bad_cases:
            cfg = work / f"bad_{bad_name}.yaml"
            cfg.write_text(
                f"listen:\n  host: 127.0.0.1\n  port: {free_port()}\n{bad_val}\nhosts:\n  \"a.local\":\n    paths:\n      \"/\":\n        file.dir: {docroot}\n"
            )
            res = subprocess.run([str(binary), "-c", str(cfg), "--mode=test"], capture_output=True, text=True)
            assert res.returncode != 0, f"expected --mode=test failure for {bad_name}"
        print("2. --mode=test rejections: OK")

        # 3. Fixture files & upstream server
        big_text = (b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n" * 800)[:524288]
        (docroot / "big.txt").write_bytes(big_text)
        (docroot / "hello.txt").write_bytes(b"Hello compression world! " * 80)
        (docroot / "tiny.txt").write_bytes(b"tiny")
        (docroot / "pic.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 2048)
        (docroot / "side.txt").write_bytes(b"PLAIN-SIDECAR " * 80)
        (docroot / "side.txt.br").write_bytes(b"PRECOMPRESSED-BR-SIDECAR")

        up_port = free_port()
        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", up_port), UpstreamHandler)
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()

        port = free_port()
        cfg = work / "silly.yaml"
        cfg.write_text(f"""listen:
  host: 127.0.0.1
  port: {port}
compress: ON
compress-minimum-size: 256
hosts:
  "comp.local":
    paths:
      "/":
        file.dir: {docroot}
        file.send-compressed: ON
      "/vary-origin":
        header.set: "Vary: Origin"
        file.dir: {docroot}
      "/off":
        compress: OFF
        file.dir: {docroot}
      "/gz-alias":
        gzip: ON
        file.dir: {docroot}
      "/status":
        status: ON
      "/status-off":
        status: ON
        header.set: "X-Compress-Hint: off"
      "/force-png":
        header.set: "X-Compress-Hint: on"
        file.dir: {docroot}
      "/seq-br-gz":
        compress: [ gzip, br ]
        file.dir: {docroot}
      "/gz-q0":
        compress:
          gzip: 0
        file.dir: {docroot}
      "/gz-q9":
        compress:
          gzip: 9
          br: 4
        file.dir: {docroot}
      "/proxy":
        proxy.reverse.url: http://127.0.0.1:{up_port}
      "/unset-hint":
        header.unset: "X-Compress-Hint"
        proxy.reverse.url: http://127.0.0.1:{up_port}
  "mime.local":
    compress: ON
    compress-minimum-size: 128
    file.mime.addtypes:
      "application/x-silly-rpc":
        extensions: [".srpc"]
        is_compressible: YES
      "text/plain":
        extensions: [".txt"]
        is_compressible: NO
    paths:
      "/proxy":
        proxy.reverse.url: http://127.0.0.1:{up_port}
""")
        env = os.environ.copy()
        proc = subprocess.Popen([str(binary), "-c", str(cfg)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(port, proc)

            # 3 & 4. Live HTTP/1.1 & HTTP/2 decompression across generated, static, proxied
            for enc in ("gzip", "br", "zstd"):
                # Static
                st, hdrs, body = req(port, "GET", "/hello.txt", {"Host": "comp.local", "Accept-Encoding": enc})
                assert st == 200 and hdrs.get("content-encoding") == enc, f"static {enc} failed: {st} {hdrs}"
                assert decompress_body(enc, body) == (docroot / "hello.txt").read_bytes()
                assert "accept-encoding" in hdrs.get("vary", "").lower()
                assert hdrs.get("etag", "").startswith('W/"'), f"expected weak ETag, got {hdrs.get('etag')}"
                assert "accept-ranges" not in hdrs, f"expected Accept-Ranges stripped, got {hdrs}"

                # Generated (/status)
                st, hdrs, body = req(port, "GET", "/status", {"Host": "comp.local", "Accept-Encoding": enc})
                assert st == 200 and hdrs.get("content-encoding") == enc, f"status {enc} failed: {st} {hdrs}"
                assert len(decompress_body(enc, body)) > 0

                # Proxied plain JSON
                st, hdrs, body = req(port, "GET", "/proxy/plain.json", {"Host": "comp.local", "Accept-Encoding": enc})
                assert st == 200 and hdrs.get("content-encoding") == enc, f"proxy {enc} failed: {st} {hdrs}"
                assert b'"ok":true' in decompress_body(enc, body)

                # HTTP/2
                st, hdrs, body = req_h2(port, "/hello.txt", {"Host": "comp.local", "Accept-Encoding": enc})
                assert st == 200 and hdrs.get("content-encoding") == enc, f"h2 {enc} failed: {st} {hdrs}"
                assert decompress_body(enc, body) == (docroot / "hello.txt").read_bytes()

            # Vary merge with header.set Vary: Origin
            st, hdrs, body = req(port, "GET", "/vary-origin/hello.txt", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip"
            vary_l = hdrs.get("vary", "").lower()
            assert "origin" in vary_l and "accept-encoding" in vary_l, f"Vary merge failed: {hdrs.get('vary')}"

            # Proxied already-gzipped JSON: no double compression
            st, hdrs, body = req(port, "GET", "/proxy/pre.json", {"Host": "comp.local", "Accept-Encoding": "br, gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip"
            assert b'"precompressed":true' in gzip.decompress(body)

            # 5. Skips
            # < compress-minimum-size
            st, hdrs, body = req(port, "GET", "/tiny.txt", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and "content-encoding" not in hdrs and body == b"tiny"

            # Non-compressible .png
            st, hdrs, body = req(port, "GET", "/pic.png", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and "content-encoding" not in hdrs

            # Range / 206
            st, hdrs, body = req(port, "GET", "/hello.txt", {"Host": "comp.local", "Accept-Encoding": "gzip", "Range": "bytes=0-9"})
            assert st == 206 and "content-encoding" not in hdrs

            # HEAD
            st, hdrs, body = req(port, "HEAD", "/hello.txt", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and "content-encoding" not in hdrs and body == b""

            # Cache-Control: no-transform
            st, hdrs, body = req(port, "GET", "/proxy/notransform.json", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and "content-encoding" not in hdrs and b'"nt":true' in body

            # Rank 51 sidecar .br (no double compression)
            st, hdrs, body = req(port, "GET", "/side.txt", {"Host": "comp.local", "Accept-Encoding": "br, gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "br" and body == b"PRECOMPRESSED-BR-SIDECAR"

            # Host/Path overrides & gzip alias
            off_port = free_port()
            off_cfg = work / "off.yaml"
            off_cfg.write_text(f"""listen:
  host: 127.0.0.1
  port: {off_port}
hosts:
  "off.local":
    compress: OFF
    paths:
      "/":
        file.dir: {docroot}
""")
            off_proc = subprocess.Popen([str(binary), "-c", str(off_cfg)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                wait_port(off_port, off_proc)
                st, hdrs, _ = req(off_port, "GET", "/hello.txt", {"Host": "off.local", "Accept-Encoding": "gzip"})
                assert st == 200 and "content-encoding" not in hdrs
            finally:
                if off_proc.poll() is None:
                    off_proc.send_signal(signal.SIGTERM)
                    off_proc.wait(timeout=5)
            st, hdrs, _ = req(port, "GET", "/off/hello.txt", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and "content-encoding" not in hdrs
            st, hdrs, body = req(port, "GET", "/gz-alias/hello.txt", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip"
            assert decompress_body("gzip", body) == (docroot / "hello.txt").read_bytes()

            # 6. Slow-reader TCP drain of 512 KiB static file
            drained = slow_reader_http1(port, "/big.txt", "comp.local")
            assert drained == big_text, f"slow-reader mismatch: {len(drained)} != {len(big_text)}"

            # 7. Compression hints, H2O quality/sequence syntax, header rewrite ordering, proxy MIME
            # Upstream X-Compress-Hint: on on image/png
            st, hdrs, body = req(port, "GET", "/proxy/hint-on.png", {"Host": "comp.local", "Accept-Encoding": "br, gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "br"
            assert "x-compress-hint" not in hdrs
            assert decompress_body("br", body).startswith(b"\x89PNG")

            # Upstream X-Compress-Hint: off on application/json
            st, hdrs, body = req(port, "GET", "/proxy/hint-off.json", {"Host": "comp.local", "Accept-Encoding": "br, gzip"})
            assert st == 200 and "content-encoding" not in hdrs
            assert "x-compress-hint" not in hdrs
            assert hdrs.get("etag") == '"up-strong"'
            assert hdrs.get("accept-ranges") == "bytes"

            # Upstream X-Compress-Hint: gzip + weak ETag + Vary: *
            st, hdrs, body = req(port, "GET", "/proxy/hint-gzip.json", {"Host": "comp.local", "Accept-Encoding": "br, zstd, gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip"
            assert "x-compress-hint" not in hdrs
            assert hdrs.get("etag") == 'W/"up-weak"'
            assert hdrs.get("vary") == "*"
            assert b'"hint":"gzip"' in decompress_body("gzip", body)

            # Rank 29 header.set / header.unset ordering
            st, hdrs, _ = req(port, "GET", "/status-off", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and "content-encoding" not in hdrs and "x-compress-hint" not in hdrs

            st, hdrs, body = req(port, "GET", "/force-png/pic.png", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip" and "x-compress-hint" not in hdrs
            assert decompress_body("gzip", body) == (docroot / "pic.png").read_bytes()

            st, hdrs, body = req(port, "GET", "/unset-hint/hint-off.json", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip" and "x-compress-hint" not in hdrs

            # H2O sequence [gzip, br] and gzip quality 0 vs 9 size comparison
            st, hdrs, body = req(port, "GET", "/seq-br-gz/hello.txt", {"Host": "comp.local", "Accept-Encoding": "zstd, br"})
            assert st == 200 and hdrs.get("content-encoding") == "br"
            st0, hdrs0, body0 = req(port, "GET", "/gz-q0/hello.txt", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            st9, hdrs9, body9 = req(port, "GET", "/gz-q9/hello.txt", {"Host": "comp.local", "Accept-Encoding": "gzip"})
            assert st0 == 200 and st9 == 200
            assert hdrs0.get("content-encoding") == "gzip" and hdrs9.get("content-encoding") == "gzip"
            assert len(body9) < len(body0), f"expected q9 ({len(body9)}) < q0 ({len(body0)})"
            assert decompress_body("gzip", body0) == decompress_body("gzip", body9)

            # Custom file.mime.addtypes on proxied responses
            st, hdrs, body = req(port, "GET", "/proxy/srpc", {"Host": "mime.local", "Accept-Encoding": "gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip"
            assert b"silly-rpc-frame-payload-" in decompress_body("gzip", body)

            st, hdrs, body = req(port, "GET", "/proxy/plain.txt", {"Host": "mime.local", "Accept-Encoding": "gzip"})
            assert st == 200 and "content-encoding" not in hdrs

            # HTTP/2 hint test
            st, hdrs, body = req_h2(port, "/proxy/hint-gzip.json", {"Host": "comp.local", "Accept-Encoding": "br, gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip" and "x-compress-hint" not in hdrs

            print("3-7. live HTTP/1.1, HTTP/2, hints, quality, header-rewrites, proxy MIME, slow-reader: OK")
        except Exception:
            if proc.poll() is not None:
                _, err = proc.communicate()
                print(f"SERVER EXITED ({proc.returncode}): {err.decode(errors='replace')}", file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
            upstream.shutdown()
            upstream.server_close()

    print("wire.py passed")


if __name__ == "__main__":
    main()
