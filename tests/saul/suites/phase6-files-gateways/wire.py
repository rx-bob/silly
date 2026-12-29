#!/usr/bin/env python3
"""Phase 6 files & gateways release check suite against live -O2 silly-server + silly-cgi."""

import gzip
import http.client
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def generate_cert(tmp: Path) -> tuple[Path, Path]:
    cert = tmp / "cert.pem"
    key = tmp / "key.pem"
    openssl = os.environ.get("OPENSSL", "openssl")
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def wait_for_tcp(host: str, port: int, proc: subprocess.Popen | None = None, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Server exited early (rc={proc.returncode}): {err}")
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for {host}:{port}")


def wait_for_unix(path: Path, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(str(path))
                return
            except OSError:
                pass
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for unix socket {path}")


def http_req(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("usage: wire.py <silly-server-bin> <silly-cgi-bin>")
    server_bin = Path(sys.argv[1]).resolve()
    cgi_bin = Path(sys.argv[2]).resolve()

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = generate_cert(tmp)
        docroot = tmp / "docroot"
        docroot.mkdir()
        (docroot / "sub").mkdir()
        (docroot / "errors").mkdir()

        # 1. Static identity + sidecar files
        hello_body = b"Hello Phase 6 World! 0123456789ABCDEF\n"
        (docroot / "hello.txt").write_bytes(hello_body)
        (docroot / "hello.txt.gz").write_bytes(b"PRECOMPRESSED-GZ-SIDECAR")
        (docroot / "hello.txt.br").write_bytes(b"PRECOMPRESSED-BR-SIDECAR")
        (docroot / "hello.txt.zst").write_bytes(b"PRECOMPRESSED-ZST-SIDECAR")

        # 2. Dynamic > 2 KiB file for on-the-fly gzip
        dynamic_body = (b"dynamic-gzip-payload-line-0123456789abcdef\n" * 64)
        assert len(dynamic_body) > 2048
        (docroot / "dynamic.txt").write_bytes(dynamic_body)

        # 5. Directory index
        index_body = b"<html><body>sub-index</body></html>\n"
        (docroot / "sub" / "index.html").write_bytes(index_body)

        # 6. Delegated 404 error-doc
        err404_body = b"<html><body>custom-404-page</body></html>\n"
        (docroot / "errors" / "404.html").write_bytes(err404_body)

        # 7. Bundled CGI script (hello.cgi)
        hello_cgi = docroot / "hello.cgi"
        hello_cgi.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "clen = int(os.environ.get('CONTENT_LENGTH', '0') or '0')\n"
            "body = sys.stdin.read(clen) if clen > 0 else ''\n"
            "payload = {\n"
            "    'SCRIPT_NAME': os.environ.get('SCRIPT_NAME', ''),\n"
            "    'PATH_INFO': os.environ.get('PATH_INFO', ''),\n"
            "    'QUERY_STRING': os.environ.get('QUERY_STRING', ''),\n"
            "    'SCRIPT_FILENAME': os.environ.get('SCRIPT_FILENAME', ''),\n"
            "    'DOCUMENT_ROOT': os.environ.get('DOCUMENT_ROOT', ''),\n"
            "    'GATEWAY_INTERFACE': os.environ.get('GATEWAY_INTERFACE', ''),\n"
            "    'HTTP_AUTHORIZATION': os.environ.get('HTTP_AUTHORIZATION'),\n"
            "    'STDIN': body,\n"
            "}\n"
            "out = json.dumps(payload).encode('utf-8')\n"
            "sys.stdout.write('Status: 200 OK\\r\\nContent-Type: application/json\\r\\n\\r\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stdout.buffer.write(out)\n"
            "sys.stdout.buffer.flush()\n"
        )
        hello_cgi.chmod(0o755)

        # 9. Slow streaming CGI script (slow.cgi) for mid-stream cancellation
        slow_pid_file = tmp / "slow_cgi.pid"
        slow_cgi = docroot / "slow.cgi"
        slow_cgi.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys, time\n"
            f"with open({str(slow_pid_file)!r}, 'w') as f:\n"
            "    f.write(str(os.getpid()))\n"
            "sys.stdout.write('Status: 200 OK\\r\\nContent-Type: text/plain\\r\\n\\r\\n')\n"
            "sys.stdout.write('first-chunk\\n')\n"
            "sys.stdout.flush()\n"
            "for i in range(60):\n"
            "    time.sleep(0.25)\n"
            "    sys.stdout.write(f'chunk-{i}\\n')\n"
            "    sys.stdout.flush()\n"
        )
        slow_cgi.chmod(0o755)

        fcgi_sock = Path(f"/tmp/silly-fcgi-p6-{os.getpid()}.sock")
        if fcgi_sock.exists():
            fcgi_sock.unlink()

        h1_port = free_port()
        errlog = tmp / "error.log"
        cfg = tmp / "silly.yaml"
        cfg.write_text(
            f"""error-log: {errlog}
max-reprocesses: 3
expires: 1 day
compress: [gzip]
file.send-compressed: ON
error-doc:
  status: 404
  url: /errors/404.html
hosts:
  "127.0.0.1:{h1_port}":
    listen:
      host: 127.0.0.1
      port: {h1_port}
    paths:
      "/":
        file.dir: {docroot}
        file.custom-handler:
          extension: .cgi
          fastcgi.connect:
            port: {fcgi_sock}
            type: unix
      "/loop1":
        redirect:
          status: 302
          internal: YES
          url: /loop2
      "/loop2":
        redirect:
          status: 302
          internal: YES
          url: /loop1
"""
        )

        cgi_proc = subprocess.Popen(
            [str(cgi_bin), "--listen", str(fcgi_sock)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        srv_proc = None
        try:
            wait_for_unix(fcgi_sock)
            srv_proc = subprocess.Popen(
                [str(server_bin), "-c", str(cfg)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            wait_for_tcp("127.0.0.1", h1_port, srv_proc)

            # 1. Identity GET
            st, hdrs, body = http_req(h1_port, "GET", "/hello.txt")
            assert st == 200, f"1. identity GET status {st}"
            assert body == hello_body, f"1. identity body mismatch: {body!r}"
            assert "etag" in hdrs, f"1. missing ETag: {hdrs}"
            assert "last-modified" in hdrs, f"1. missing Last-Modified: {hdrs}"
            assert "cache-control" in hdrs, f"1. missing Cache-Control: {hdrs}"
            assert hdrs.get("accept-ranges") == "bytes", f"1. bad Accept-Ranges: {hdrs}"
            etag = hdrs["etag"]
            last_mod = hdrs["last-modified"]

            # 2. Compressed sidecars (.gz, .br, .zst) + on-the-fly gzip on dynamic.txt
            for enc, expected in [
                ("gzip", b"PRECOMPRESSED-GZ-SIDECAR"),
                ("br", b"PRECOMPRESSED-BR-SIDECAR"),
                ("zstd", b"PRECOMPRESSED-ZST-SIDECAR"),
            ]:
                st, hdrs, body = http_req(h1_port, "GET", "/hello.txt", {"Accept-Encoding": enc})
                assert st == 200, f"2. sidecar {enc} status {st}"
                assert hdrs.get("content-encoding") == enc, f"2. sidecar {enc} CE: {hdrs}"
                assert body == expected, f"2. sidecar {enc} body: {body!r}"

            st, hdrs, body = http_req(h1_port, "GET", "/dynamic.txt", {"Accept-Encoding": "gzip"})
            assert st == 200, f"2. dynamic gzip status {st}"
            assert hdrs.get("content-encoding") == "gzip", f"2. dynamic gzip CE: {hdrs}"
            assert gzip.decompress(body) == dynamic_body, "2. dynamic gzip round-trip mismatch"

            # 3. Conditional (If-None-Match & If-Modified-Since -> 304)
            st, _, body = http_req(h1_port, "GET", "/hello.txt", {"If-None-Match": etag})
            assert st == 304 and body == b"", f"3. If-None-Match got {st} {body!r}"
            st, _, body = http_req(h1_port, "GET", "/hello.txt", {"If-Modified-Since": last_mod})
            assert st == 304 and body == b"", f"3. If-Modified-Since got {st} {body!r}"

            # 4. Ranged (206 & 416)
            st, hdrs, body = http_req(h1_port, "GET", "/hello.txt", {"Range": "bytes=0-9"})
            assert st == 206 and body == hello_body[:10], f"4. Range 0-9 got {st} {body!r}"
            st, _, _ = http_req(h1_port, "GET", "/hello.txt", {"Range": "bytes=999999-"})
            assert st == 416, f"4. Range 999999- got {st}"

            # 5. Directory index (/sub -> 301 /sub/, /sub/ -> 200, HEAD /sub/ -> 200 empty)
            st, hdrs, _ = http_req(h1_port, "GET", "/sub")
            assert st == 301 and hdrs.get("location", "").endswith("/sub/"), f"5. /sub got {st} {hdrs}"
            st, _, body = http_req(h1_port, "GET", "/sub/")
            assert st == 200 and body == index_body, f"5. /sub/ got {st} {body!r}"
            st, _, body = http_req(h1_port, "HEAD", "/sub/")
            assert st == 200 and body == b"", f"5. HEAD /sub/ got {st} {body!r}"

            # 6. Delegated error-doc (404 -> /errors/404.html)
            st, _, body = http_req(h1_port, "GET", "/no-such-file")
            assert st == 404 and body == err404_body, f"6. 404 error-doc got {st} {body!r}"

            # 7. Bundled CGI script with PATH_INFO + Authorization strip + POST stdin
            st, _, body = http_req(
                h1_port,
                "GET",
                "/hello.cgi/alpha/beta?x=7",
                headers={"Authorization": "Bearer secret-token"},
            )
            assert st == 200, f"7. CGI GET status {st}"
            info = json.loads(body.decode("utf-8"))
            assert info["SCRIPT_NAME"] == "/hello.cgi", f"7. SCRIPT_NAME: {info}"
            assert info["PATH_INFO"] == "/alpha/beta", f"7. PATH_INFO: {info}"
            assert info["QUERY_STRING"] == "x=7", f"7. QUERY_STRING: {info}"
            assert info["SCRIPT_FILENAME"] == str(hello_cgi), f"7. SCRIPT_FILENAME: {info}"
            assert info["DOCUMENT_ROOT"] == str(docroot), f"7. DOCUMENT_ROOT: {info}"
            assert info["GATEWAY_INTERFACE"] == "CGI/1.1", f"7. GATEWAY_INTERFACE: {info}"
            assert info["HTTP_AUTHORIZATION"] is None, f"7. Authorization not stripped: {info}"

            st, _, body = http_req(
                h1_port,
                "POST",
                "/hello.cgi/echo",
                headers={"Content-Type": "text/plain"},
                body=b"cgi-stdin-payload",
            )
            assert st == 200, f"7. CGI POST status {st}"
            post_info = json.loads(body.decode("utf-8"))
            assert post_info["STDIN"] == "cgi-stdin-payload", f"7. CGI POST stdin: {post_info}"

            # 8. Rewrite/redirect cycle (/loop1 <-> /loop2 with max-reprocesses: 3 -> 502 + error-log)
            st, _, _ = http_req(h1_port, "GET", "/loop1")
            assert st == 502, f"8. loop1 got {st}"
            err_text = errlog.read_text() if errlog.exists() else ""
            assert "reprocess" in err_text.lower() or "loop" in err_text.lower() or "cycle" in err_text.lower(), (
                f"8. missing cycle diagnostic in error-log: {err_text!r}"
            )

            # 9. Mid-stream cancellation cleanup
            sock = socket.create_connection(("127.0.0.1", h1_port), timeout=5)
            sock.sendall(b"GET /slow.cgi HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            buf = b""
            deadline = time.monotonic() + 5.0
            while b"first-chunk" not in buf and time.monotonic() < deadline:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            assert b"first-chunk" in buf, f"9. did not receive first-chunk: {buf!r}"
            sock.close()

            # Wait < 1s for slow.cgi child to terminate and be reaped
            slow_pid = int(slow_pid_file.read_text().strip())
            reap_deadline = time.monotonic() + 1.0
            alive = True
            while time.monotonic() < reap_deadline:
                try:
                    os.kill(slow_pid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    alive = False
                    break
            assert not alive, f"9. slow.cgi pid {slow_pid} still alive after 1s"

            # Subsequent static & CGI requests succeed
            st, _, body = http_req(h1_port, "GET", "/hello.txt")
            assert st == 200 and body == hello_body, f"9. post-cancel static failed: {st}"
            st, _, body = http_req(h1_port, "GET", "/hello.cgi/after")
            assert st == 200 and json.loads(body.decode())["PATH_INFO"] == "/after", "9. post-cancel CGI failed"

            # SIGTERM drains silly-server + silly-cgi < 200ms with rc == 0 and 0 leaked sockets
            t0 = time.monotonic()
            srv_proc.send_signal(signal.SIGTERM)
            cgi_proc.send_signal(signal.SIGTERM)
            srv_rc = srv_proc.wait(timeout=1.0)
            cgi_rc = cgi_proc.wait(timeout=1.0)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            assert srv_rc == 0, f"9. silly-server rc={srv_rc}"
            assert cgi_rc == 0, f"9. silly-cgi rc={cgi_rc}"
            assert elapsed_ms < 200.0, f"9. drain took {elapsed_ms:.1f}ms (>= 200ms)"
            assert not fcgi_sock.exists(), f"9. leaked socket {fcgi_sock}"

            print(f"phase6-files-gateways: all 9 scenarios passed (drain {elapsed_ms:.1f}ms)")
        except Exception:
            if srv_proc is not None and srv_proc.stderr is not None:
                srv_proc.poll()
                print(f"[debug] srv_proc rc={srv_proc.returncode} stderr={srv_proc.stderr.read()!r}", file=sys.stderr)
            if errlog.exists():
                print(f"[debug] error-log={errlog.read_text()!r}", file=sys.stderr)
            raise
        finally:
            for p in (srv_proc, cgi_proc):
                if p is not None and p.poll() is None:
                    p.kill()
                    p.wait()
            if fcgi_sock.exists():
                fcgi_sock.unlink()


if __name__ == "__main__":
    main()
