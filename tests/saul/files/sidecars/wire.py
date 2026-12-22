#!/usr/bin/env python3
"""Live wire verification for Rank 51 Brotli and Zstandard sidecars."""

import http.client
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/standalone/fixture_support"))
import directives as directives_fixture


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
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank51-impl-goose")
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


def write_ts(path: Path, data: bytes, mtime: float) -> None:
    path.write_bytes(data)
    os.utime(path, (mtime, mtime))


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        binary = build_server(work)

        # 1. --list-directives parity
        out = subprocess.check_output([str(binary), "--list-directives"], text=True).strip().splitlines()
        assert out == directives_fixture.expected_directives(), "directive list mismatch"

        # 2. --mode=test rejections (gunzip, invalid scalar, non-scalar)
        docroot = work / "www"
        (docroot / "idx").mkdir(parents=True)
        for bad_name, bad_val in [
            ("gunzip", "file.send-compressed: gunzip"),
            ("bad_sc", "file.send-compressed: MAYBE"),
            ("bad_gz", "file.send-gzip: 123"),
            ("seq", "file.send-compressed:\n  - ON"),
        ]:
            cfg = work / f"bad_{bad_name}.yaml"
            cfg.write_text(
                f"listen:\n  host: 127.0.0.1\n  port: {free_port()}\n{bad_val}\nhosts:\n  \"a.local\":\n    paths:\n      \"/\":\n        file.dir: {docroot}\n"
            )
            res = subprocess.run([str(binary), "-c", str(cfg), "--mode=test"], capture_output=True, text=True)
            assert res.returncode != 0, f"expected --mode=test failure for {bad_name}"

        # 3. Fixture files
        now = time.time()
        write_ts(docroot / "app.txt", b"PLAIN-BODY", now)
        write_ts(docroot / "app.txt.br", b"BROTLI-BODY", now)
        write_ts(docroot / "app.txt.zst", b"ZST-BODY", now)
        write_ts(docroot / "app.txt.zstd", b"ZSTD-BODY", now)
        write_ts(docroot / "app.txt.gz", b"GZIP-BODY", now)

        write_ts(docroot / "zonly.txt", b"ZONLY-ORIG", now)
        write_ts(docroot / "zonly.txt.zstd", b"ZONLY-ZSTD", now)

        write_ts(docroot / "stale.txt", b"STALE-ORIG", now)
        write_ts(docroot / "stale.txt.br", b"STALE-BR", now - 60)
        write_ts(docroot / "stale.txt.zst", b"FRESH-ZST", now)

        write_ts(docroot / "sym.txt", b"SYM-ORIG", now)
        os.symlink(docroot / "sym.txt", docroot / "sym.txt.br")
        (docroot / "sym.txt.zst").mkdir()
        write_ts(docroot / "sym.txt.gz", b"SYM-GZ", now)

        write_ts(docroot / "plain.txt", b"ONLY-PLAIN", now)
        write_ts(docroot / "pic.png", b"PNG-BYTES", now)
        write_ts(docroot / "pic.png.br", b"PNG-BR", now)
        write_ts(docroot / "data.foo", b"FOO-ORIG", now)
        write_ts(docroot / "data.foo.br", b"FOO-BR", now)
        write_ts(docroot / "idx" / "index.html", b"INDEX-ORIG", now)
        write_ts(docroot / "idx" / "index.html.br", b"INDEX-BR", now)

        port = free_port()
        cfg = work / "live.yaml"
        cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {port}
file.send-compressed: ON
hosts:
  "on.local":
    file.mime.addtypes:
      "application/x-foo":
        extensions: [".foo"]
        is_compressible: ON
    paths:
      "/":
        file.dir: {docroot}
      "/off":
        file.send-compressed: OFF
        file.dir: {docroot}
  "gzipoff.local":
    file.send-gzip: OFF
    paths:
      "/":
        file.dir: {docroot}
"""
        )
        proc = subprocess.Popen([str(binary), "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(port)

            # br > zstd > gzip
            st, h_br, b_br = req(port, "GET", "/app.txt", {"Host": "on.local", "Accept-Encoding": "gzip, zstd, br"})
            assert st == 200 and h_br.get("content-encoding") == "br" and b_br == b"BROTLI-BODY"
            assert "accept-encoding" in h_br.get("vary", "").lower()

            # .zst over .zstd
            st, h_zst, b_zst = req(port, "GET", "/app.txt", {"Host": "on.local", "Accept-Encoding": "br;q=0, zstd, gzip"})
            assert st == 200 and h_zst.get("content-encoding") == "zstd" and b_zst == b"ZST-BODY"

            # .zstd fallback
            st, h_zstd, b_zstd = req(port, "GET", "/zonly.txt", {"Host": "on.local", "Accept-Encoding": "zstd"})
            assert st == 200 and h_zstd.get("content-encoding") == "zstd" and b_zstd == b"ZONLY-ZSTD"

            # stale cascade
            st, h_sc, b_sc = req(port, "GET", "/stale.txt", {"Host": "on.local", "Accept-Encoding": "br, zstd"})
            assert st == 200 and h_sc.get("content-encoding") == "zstd" and b_sc == b"FRESH-ZST"

            # symlink .br and dir .zst rejected -> .gz
            st, h_sym, b_sym = req(port, "GET", "/sym.txt", {"Host": "on.local", "Accept-Encoding": "br, zstd, gzip"})
            assert st == 200 and h_sym.get("content-encoding") == "gzip" and b_sym == b"SYM-GZ"

            # ETags & If-None-Match
            st, h_id, b_id = req(port, "GET", "/app.txt", {"Host": "on.local"})
            assert st == 200 and "content-encoding" not in h_id and b_id == b"PLAIN-BODY"
            assert h_id["etag"] != h_br["etag"] != h_zst["etag"]

            st, _, _ = req(port, "GET", "/app.txt", {"Host": "on.local", "Accept-Encoding": "br", "If-None-Match": h_id["etag"]})
            assert st == 200
            st, h_304, _ = req(port, "GET", "/app.txt", {"Host": "on.local", "Accept-Encoding": "br", "If-None-Match": h_br["etag"]})
            assert st == 304 and h_304.get("content-encoding") == "br"

            # Range single, multipart, 416, If-Range, HEAD, 406
            st, h_rng, b_rng = req(port, "GET", "/app.txt", {"Host": "on.local", "Accept-Encoding": "br", "Range": "bytes=0-3"})
            assert st == 206 and h_rng.get("content-encoding") == "br" and b_rng == b"BROT"

            st, h_mp, b_mp = req(port, "GET", "/app.txt", {"Host": "on.local", "Accept-Encoding": "zstd", "Range": "bytes=0-1,2-3"})
            assert st == 206 and "multipart/byteranges" in h_mp.get("content-type", "") and b"Content-Encoding: zstd" in b_mp

            st, _, _ = req(port, "GET", "/app.txt", {"Host": "on.local", "Accept-Encoding": "br", "Range": "bytes=999-1000"})
            assert st == 416

            st, _, b_ifr = req(port, "GET", "/app.txt", {"Host": "on.local", "Accept-Encoding": "br", "Range": "bytes=0-3", "If-Range": h_id["etag"]})
            assert st == 200 and b_ifr == b"BROTLI-BODY"

            st, h_hd, b_hd = req(port, "HEAD", "/app.txt", {"Host": "on.local", "Accept-Encoding": "br"})
            assert st == 200 and h_hd.get("content-encoding") == "br" and h_hd.get("content-length") == "11" and b_hd == b""

            st, _, _ = req(port, "GET", "/plain.txt", {"Host": "on.local", "Accept-Encoding": "br, identity;q=0"})
            assert st == 406

            # MIME compressibility default (.png) & custom (.foo)
            st, h_png, b_png = req(port, "GET", "/pic.png", {"Host": "on.local", "Accept-Encoding": "br"})
            assert st == 200 and "content-encoding" not in h_png and "vary" not in h_png and b_png == b"PNG-BYTES"

            st, h_foo, b_foo = req(port, "GET", "/data.foo", {"Host": "on.local", "Accept-Encoding": "br"})
            assert st == 200 and h_foo.get("content-encoding") == "br" and b_foo == b"FOO-BR"

            # Rank 50 file.index serving index.html.br
            st, h_idx, b_idx = req(port, "GET", "/idx/", {"Host": "on.local", "Accept-Encoding": "br"})
            assert st == 200 and h_idx.get("content-encoding") == "br" and b_idx == b"INDEX-BR"

            # Path override OFF & Host file.send-gzip: OFF alias
            st, h_poff, b_poff = req(port, "GET", "/off/app.txt", {"Host": "on.local", "Accept-Encoding": "br"})
            assert st == 200 and "content-encoding" not in h_poff and "vary" not in h_poff and b_poff == b"PLAIN-BODY"

            st, h_hoff, b_hoff = req(port, "GET", "/app.txt", {"Host": "gzipoff.local", "Accept-Encoding": "br, zstd, gzip"})
            assert st == 200 and "content-encoding" not in h_hoff and "vary" not in h_hoff and b_hoff == b"PLAIN-BODY"
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)
    print("sidecars wire verification passed")


if __name__ == "__main__":
    main()
