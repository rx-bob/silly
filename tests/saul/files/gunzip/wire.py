#!/usr/bin/env python3
"""Live silly-server wire verification for compressed-only and gunzip fallback."""

from __future__ import annotations

import gzip
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests" / "standalone" / "fixture_support"))
import directives as directives_mod  # type: ignore


def build_server(out_path: Path) -> None:
    subprocess.run(
        ["goose", "build", "-o", str(out_path), "cmd/silly-server/main.goose"],
        cwd=ROOT,
        check=True,
    )


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"server did not listen on {port}")


def raw_exchange(port: int, req: bytes, max_bytes: int = 2_000_000) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.sendall(req)
        chunks = []
        total = 0
        while total < max_bytes:
            data = s.recv(8192)
            if not data:
                break
            chunks.append(data)
            total += len(data)
        return b"".join(chunks)


def parse_http(raw: bytes) -> tuple[int, dict[str, str], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    status = int(lines[0].split()[1])
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    if hdrs.get("transfer-encoding", "").lower() == "chunked":
        out = bytearray()
        pos = 0
        while pos < len(body):
            crlf = body.find(b"\r\n", pos)
            if crlf < 0:
                break
            size = int(body[pos:crlf].split(b";", 1)[0], 16)
            pos = crlf + 2
            if size == 0:
                break
            out.extend(body[pos : pos + size])
            pos += size + 2
        body = bytes(out)
    return status, hdrs, body


def check_cli_and_config(server: Path, docroot: Path) -> None:
    listed = subprocess.run([str(server), "--list-directives"], capture_output=True, text=True, check=True)
    got = [l.strip() for l in listed.stdout.splitlines() if l.strip()]
    expected = list(directives_mod.expected_directives())
    assert got == expected, f"--list-directives mismatch"

    for val in ("ON", "OFF", "gunzip", "GUNZIP", "Gunzip"):
        for directive in ("file.send-compressed", "file.send-gzip"):
            cfg = f'{directive}: {val}\nhosts:\n  "127.0.0.1:8080":\n    listen:\n      port: 8080\n    paths:\n      "/":\n        file.dir: {docroot}\n'
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
                tf.write(cfg)
                p = Path(tf.name)
            try:
                r = subprocess.run([str(server), "--mode=test", "-c", str(p)], capture_output=True, text=True)
                assert r.returncode == 0, f"expected valid {directive}: {val}, got {r.stderr}"
            finally:
                p.unlink(missing_ok=True)

    for bad in ("MAYBE", "123", "[ON]", "{a: 1}"):
        cfg = f'file.send-compressed: {bad}\nhosts:\n  "127.0.0.1:8080":\n    listen:\n      port: 8080\n    paths:\n      "/":\n        file.dir: {docroot}\n'
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
            tf.write(cfg)
            p = Path(tf.name)
        try:
            r = subprocess.run([str(server), "--mode=test", "-c", str(p)], capture_output=True, text=True)
            assert r.returncode != 0, f"expected invalid {bad} to fail"
        finally:
            p.unlink(missing_ok=True)
    print("CLI --list-directives and --mode=test checks: ok")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="silly_gunzip_wire_") as td:
        tmp = Path(td)
        server = tmp / "silly-server"
        docroot = tmp / "www"
        docroot.mkdir()
        (docroot / "idx").mkdir()

        (docroot / "only.txt.br").write_bytes(b"BR-COMPRESSED-ONLY")
        (docroot / "only.txt.zst").write_bytes(b"ZST-COMPRESSED-ONLY")
        (docroot / "gzonly.txt.gz").write_bytes(gzip.compress(b"hello live gunzip"))
        (docroot / "multi.txt.gz").write_bytes(gzip.compress(b"part1-") + gzip.compress(b"part2"))
        (docroot / "empty.txt.gz").write_bytes(gzip.compress(b""))
        (docroot / "bronly.txt.br").write_bytes(b"ONLY-BR")
        (docroot / "idx" / "index.html.gz").write_bytes(gzip.compress(b"<h1>idx-gz</h1>"))
        (docroot / "corrupt.txt.gz").write_bytes(b"not-valid-gzip")
        (docroot / "bomb.txt.gz").write_bytes(gzip.compress(b"\x00" * (5 * 1024 * 1024), compresslevel=9))
        target = docroot / "secret.txt"
        target.write_bytes(b"SECRET")
        os.symlink(target, docroot / "sym.txt.gz")
        os.symlink(target, docroot / "symorig.txt")
        (docroot / "symorig.txt.gz").write_bytes(gzip.compress(b"should-not-fallback"))

        build_server(server)
        check_cli_and_config(server, docroot)

        port = find_free_port()
        cfg = tmp / "server.yaml"
        cfg.write_text(
            f'file.send-compressed: ON\n'
            f'hosts:\n'
            f'  "127.0.0.1:{port}":\n'
            f'    listen:\n'
            f'      host: 127.0.0.1\n'
            f'      port: {port}\n'
            f'    paths:\n'
            f'      "/off":\n'
            f'        file.send-compressed: OFF\n'
            f'        file.dir: {docroot}\n'
            f'      "/on":\n'
            f'        file.send-compressed: ON\n'
            f'        file.dir: {docroot}\n'
            f'      "/gunzip":\n'
            f'        file.send-compressed: gunzip\n'
            f'        file.dir: {docroot}\n'
            f'      "/legacy-gz":\n'
            f'        file.send-gzip: gunzip\n'
            f'        file.dir: {docroot}\n'
        )
        proc = subprocess.Popen([str(server), "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(port)

            st, _, _ = parse_http(raw_exchange(port, b"GET /off/only.txt HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n"))
            assert st == 404, f"OFF compressed-only got {st}"

            st, _, _ = parse_http(raw_exchange(port, b"GET /on/only.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st == 404, f"ON identity compressed-only got {st}"

            st, h, b = parse_http(raw_exchange(port, b"GET /on/only.txt HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br, zstd\r\nConnection: close\r\n\r\n"))
            assert st == 200 and h.get("content-encoding") == "br" and b == b"BR-COMPRESSED-ONLY"

            st, h, b = parse_http(raw_exchange(port, b"GET /gunzip/gzonly.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st == 200 and "content-encoding" not in h and "content-length" not in h
            assert h.get("accept-ranges") == "none" and b == b"hello live gunzip"
            etag_id = h["etag"]

            st, h, _ = parse_http(raw_exchange(port, b"GET /gunzip/gzonly.txt HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"))
            assert st == 200 and h.get("content-encoding") == "gzip" and h["etag"] != etag_id

            st, h, b = parse_http(raw_exchange(port, b"GET /legacy-gz/multi.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st == 200 and b == b"part1-part2"

            st, h, b = parse_http(raw_exchange(port, b"GET /gunzip/empty.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st == 200 and b == b""

            st, h, b = parse_http(raw_exchange(port, b"HEAD /gunzip/gzonly.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st == 200 and "content-length" not in h and b == b""

            st, _, b = parse_http(raw_exchange(port, f"GET /gunzip/gzonly.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: {etag_id}\r\nConnection: close\r\n\r\n".encode()))
            assert st == 304 and b == b""

            st, h, b = parse_http(raw_exchange(port, b"GET /gunzip/gzonly.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n"))
            assert st == 200 and h.get("accept-ranges") == "none" and b == b"hello live gunzip"

            st, _, _ = parse_http(raw_exchange(port, b"GET /gunzip/gzonly.txt HTTP/1.1\r\nHost: x\r\nAccept-Encoding: identity;q=0\r\nConnection: close\r\n\r\n"))
            assert st == 406

            st, _, _ = parse_http(raw_exchange(port, b"GET /gunzip/bronly.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st == 404

            st, _, _ = parse_http(raw_exchange(port, b"GET /gunzip/sym.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st == 404, f"symlink .gz should be 404, got {st}"

            st, _, _ = parse_http(raw_exchange(port, b"GET /gunzip/symorig.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st in (403, 404, 500), f"symlink orig should not fallback, got {st}"

            st, _, b = parse_http(raw_exchange(port, b"GET /gunzip/idx/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
            assert st == 200 and b == b"<h1>idx-gz</h1>"

            raw_exchange(port, b"GET /gunzip/corrupt.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            bomb_raw = raw_exchange(port, b"GET /gunzip/bomb.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            assert len(bomb_raw) < 2_000_000
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    print("gunzip wire verification passed")


if __name__ == "__main__":
    main()
