#!/usr/bin/env python3
"""Live wire verification for Ordered Index-File Search."""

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
from directives import expected_directives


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
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank50-impl-goose")
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def req(
    port: int,
    method: str,
    path: str,
    host: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"Host": host}
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers=hdrs)
    resp = conn.getresponse()
    body = resp.read()
    resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_hdrs, body


def check_list_directives(binary: Path) -> None:
    res = subprocess.run(
        [str(binary), "--list-directives"],
        capture_output=True,
        text=True,
        check=True,
    )
    actual = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    expected = expected_directives()
    assert actual == expected, f"--list-directives mismatch:\nactual={actual}\nexpected={expected}"
    print("--list-directives parity PASSED")


def check_invalid_configs(binary: Path, work: Path) -> None:
    invalid_cases = [
        ("scalar", 'listen: 8080\nfile.index: index.html\nhosts:\n  "a:8080":\n    paths:\n      "/":\n        file.dir: /tmp\n'),
        ("traversal", 'listen: 8080\nfile.index: ["../secret"]\nhosts:\n  "a:8080":\n    paths:\n      "/":\n        file.dir: /tmp\n'),
        ("slash", 'listen: 8080\nfile.index: ["a/b.html"]\nhosts:\n  "a:8080":\n    paths:\n      "/":\n        file.dir: /tmp\n'),
        ("empty-str", 'listen: 8080\nfile.index: [""]\nhosts:\n  "a:8080":\n    paths:\n      "/":\n        file.dir: /tmp\n'),
        ("dot", 'listen: 8080\nfile.index: ["."]\nhosts:\n  "a:8080":\n    paths:\n      "/":\n        file.dir: /tmp\n'),
        ("dotdot", 'listen: 8080\nfile.index: [".."]\nhosts:\n  "a:8080":\n    paths:\n      "/":\n        file.dir: /tmp\n'),
    ]
    for name, content in invalid_cases:
        cfg = work / f"invalid-{name}.yaml"
        cfg.write_text(content)
        res = subprocess.run(
            [str(binary), "--mode=test", "-c", str(cfg)],
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0, f"expected --mode=test failure for {name}, got 0"
    print("--mode=test validation rejections PASSED")


class UpstreamHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"upstream-proxy-fallback"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        binary = build_server(work)
        check_list_directives(binary)
        check_invalid_configs(binary, work)

        docroot = work / "www"
        (docroot / "d1").mkdir(parents=True)
        (docroot / "d2").mkdir(parents=True)
        (docroot / "d3" / "index.html").mkdir(parents=True)
        (docroot / "custom").mkdir(parents=True)
        (docroot / "gz").mkdir(parents=True)
        (docroot / "empty").mkdir(parents=True)

        (docroot / "d1" / "index.html").write_bytes(b"HTML-DEFAULT")
        (docroot / "d1" / "index.htm").write_bytes(b"HTM-SECOND")
        (docroot / "d2" / "index.htm").write_bytes(b"HTM-ONLY")
        (docroot / "d2" / "index.txt").write_bytes(b"TXT-THIRD")
        os.symlink(docroot / "d1" / "index.html", docroot / "d3" / "index.htm")
        (docroot / "d3" / "index.txt").write_bytes(b"TXT-AFTER-DIR-SYMLINK")
        (docroot / "custom" / "app.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")
        (docroot / "custom" / "home.silly").write_bytes(b"SILLY-CUSTOM")

        gz_raw = b"GZIP-INDEX-BODY" * 20
        (docroot / "gz" / "index.html").write_bytes(gz_raw)
        (docroot / "gz" / "index.html.gz").write_bytes(gzip.compress(gz_raw))

        fallback_root = work / "fallback"
        (fallback_root / "empty").mkdir(parents=True)
        (fallback_root / "empty" / "index.html").write_bytes(b"FALLBACK-DOCROOT")

        upstream_port = free_port()
        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", upstream_port), UpstreamHandler)
        ut = threading.Thread(target=upstream.serve_forever, daemon=True)
        ut.start()

        port = free_port()
        cfg = work / "site.yaml"
        cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {port}
hosts:
  "default.test":
    paths:
      "/":
        file.dir: {docroot}
      "/listed":
        file.dirlisting: ON
        file.dir: {docroot}
      "/disabled":
        file.index: []
        file.dirlisting: ON
        file.dir: {docroot}
      "/disabled-404":
        file.index: []
        file.dir: {docroot}
      "/chain-file":
        - file.dir: {docroot}
        - file.dir: {fallback_root}
      "/chain-proxy":
        - file.dir: {docroot}
        - proxy.reverse.url: http://127.0.0.1:{upstream_port}/
  "custom.test":
    file.index: ["app.wasm", "home.silly"]
    file.mime.addtypes:
      "text/x-silly": ".silly"
    paths:
      "/":
        file.dir: {docroot}
      "/silly-only":
        file.index: ["home.silly"]
        file.dir: {docroot}
"""
        )

        proc = subprocess.Popen([str(binary), "-c", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            try:
                wait_port(port)
            except Exception:
                out, err = proc.communicate(timeout=2)
                raise RuntimeError(f"server failed to start:\nstdout={out.decode()}\nstderr={err.decode()}")

            # 1. Default ordered resolution: index.html > index.htm > index.txt
            st, hdrs, body = req(port, "GET", "/d1/", "default.test")
            assert st == 200 and body == b"HTML-DEFAULT", (st, body)
            assert "text/html" in hdrs.get("content-type", "")
            etag = hdrs.get("etag")
            assert etag

            # 2. Second candidate wins
            st, _, body = req(port, "GET", "/d2/", "default.test")
            assert st == 200 and body == b"HTM-ONLY", (st, body)

            # 3. Directory + symlink skipped, index.txt served
            st, hdrs, body = req(port, "GET", "/d3/", "default.test")
            assert st == 200 and body == b"TXT-AFTER-DIR-SYMLINK", (st, body)
            assert "text/plain" in hdrs.get("content-type", "")

            # 4. 301 trailing-slash redirect preserving query string
            st, hdrs, body = req(port, "GET", "/d1?foo=bar&x=1", "default.test")
            assert st == 301 and hdrs.get("location") == "/d1/?foo=bar&x=1" and body == b"", (st, hdrs)

            # 5. HEAD preserves status + Content-Length + empty body
            st, hdrs, body = req(port, "HEAD", "/d1/", "default.test")
            assert st == 200 and int(hdrs.get("content-length", "0")) == len(b"HTML-DEFAULT") and body == b""

            # 6. Range: bytes=0-3 -> 206 Partial Content
            st, hdrs, body = req(port, "GET", "/d1/", "default.test", {"Range": "bytes=0-3"})
            assert st == 206 and body == b"HTML" and "content-range" in hdrs

            # 7. If-None-Match -> 304 Not Modified
            st, _, body = req(port, "GET", "/d1/", "default.test", {"If-None-Match": etag})
            assert st == 304 and body == b""

            # 8. Gzip sidecar negotiation + Vary: Accept-Encoding
            st, hdrs, body = req(port, "GET", "/gz/", "default.test", {"Accept-Encoding": "gzip"})
            assert st == 200 and hdrs.get("content-encoding") == "gzip"
            assert "accept-encoding" in hdrs.get("vary", "").lower()
            assert gzip.decompress(body) == gz_raw

            # 9. Empty dir with dirlisting OFF -> 404
            st, _, _ = req(port, "GET", "/empty/", "default.test")
            assert st == 404, st

            # 10. Empty dir with dirlisting ON -> 200 HTML listing
            st, hdrs, _ = req(port, "GET", "/listed/empty/", "default.test")
            assert st == 200 and "text/html" in hdrs.get("content-type", "")

            # 11. file.index: [] disables index search -> 200 listing when dirlisting ON, 404 when OFF
            st, hdrs, body = req(port, "GET", "/disabled/d1/", "default.test")
            assert st == 200 and b"HTML-DEFAULT" not in body and "text/html" in hdrs.get("content-type", "")
            st, _, _ = req(port, "GET", "/disabled-404/d1/", "default.test")
            assert st == 404, st

            # 12. Custom host file.index + Rank 49 CompiledMimeMap
            st, hdrs, body = req(port, "GET", "/custom/", "custom.test")
            assert st == 200 and body == b"\x00asm\x01\x00\x00\x00"
            assert "application/wasm" in hdrs.get("content-type", "")

            # 13. Path override on custom.test isolates from sibling path
            st, hdrs, body = req(port, "GET", "/silly-only/custom/", "custom.test")
            assert st == 200 and body == b"SILLY-CUSTOM"
            assert "text/x-silly" in hdrs.get("content-type", "")

            # 14. Multi-action file.dir -> file.dir fall-through
            st, _, body = req(port, "GET", "/chain-file/empty/", "default.test")
            assert st == 200 and body == b"FALLBACK-DOCROOT", (st, body)
            st, _, body = req(port, "GET", "/chain-file/d1/", "default.test")
            assert st == 200 and body == b"HTML-DEFAULT", (st, body)

            # 15. Multi-action file.dir -> proxy.reverse.url fall-through
            st, _, body = req(port, "GET", "/chain-proxy/empty/", "default.test")
            assert st == 200 and body == b"upstream-proxy-fallback", (st, body)
            st, _, body = req(port, "GET", "/chain-proxy/d1/", "default.test")
            assert st == 200 and body == b"HTML-DEFAULT", (st, body)

            print("wire.py PASSED (all 15+ live wire scenarios)")
        finally:
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            upstream.shutdown()
            assert rc == 0, f"silly-server exited with {rc}"


if __name__ == "__main__":
    main()
