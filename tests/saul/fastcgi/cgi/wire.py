#!/usr/bin/env python3
"""Live wire verification for silly-cgi (CGI gateway behind silly-server)."""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0, proc=None) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            err = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(f"server exited {proc.returncode} before port {port}: {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def build_binaries(work: Path) -> tuple[Path, Path]:
    env = os.environ.copy()
    env.setdefault("GOOSE_HOME", str(work / "goose"))
    srv = work / "silly-server"
    cgi = work / "silly-cgi"
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(srv)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-cgi/main.goose"), "--offline", "-o", str(cgi)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return srv, cgi


def write_cgi_scripts(docroot: Path) -> None:
    echo = docroot / "echo.cgi"
    echo.write_text(
        f"#!{sys.executable}\n"
        + """import json, os, sys

cl = int(os.environ.get("CONTENT_LENGTH") or "0")
body = sys.stdin.read(cl) if cl > 0 else ""
payload = {
    "method": os.environ.get("REQUEST_METHOD", ""),
    "query": os.environ.get("QUERY_STRING", ""),
    "script": os.environ.get("SCRIPT_FILENAME", ""),
    "custom": os.environ.get("HTTP_X_CUSTOM", ""),
    "authz": os.environ.get("HTTP_AUTHORIZATION", ""),
    "content_type": os.environ.get("CONTENT_TYPE", ""),
    "body": body,
}
sys.stdout.write("Content-Type: application/json\\r\\n\\r\\n")
sys.stdout.write(json.dumps(payload))
"""
    )
    echo.chmod(0o755)

    headers_cgi = docroot / "headers.cgi"
    headers_cgi.write_text(
        f"""#!{sys.executable}
import sys
sys.stdout.write(
    "Status: 201 Created\\r\\n"
    "Content-Type: text/plain\\r\\n"
    "Set-Cookie: a=1; Path=/\\r\\n"
    "Set-Cookie: b=2; HttpOnly\\r\\n"
    "\\r\\n"
    "created\\n"
)
"""
    )
    headers_cgi.chmod(0o755)

    redir_cgi = docroot / "redir.cgi"
    redir_cgi.write_text(
        f"""#!{sys.executable}
import sys
sys.stdout.write("Status: 302 Found\\r\\nLocation: /next\\r\\n\\r\\n")
"""
    )
    redir_cgi.chmod(0o755)

    bad_cgi = docroot / "bad.cgi"
    bad_cgi.write_text(
        f"""#!{sys.executable}
import sys
sys.stdout.write("not a valid cgi response without header separator")
"""
    )
    bad_cgi.chmod(0o755)

    noexec_cgi = docroot / "noexec.cgi"
    noexec_cgi.write_text("#!/bin/sh\necho hi\n")
    noexec_cgi.chmod(0o644)

    slow_cgi = docroot / "slow.cgi"
    slow_cgi.write_text(
        f"""#!{sys.executable}
import os, sys, time
time.sleep(0.05)
sys.stdout.write("Content-Type: text/plain\\r\\n\\r\\n" + os.environ.get("QUERY_STRING", "ok"))
"""
    )
    slow_cgi.chmod(0o755)


def write_conf(conf: Path, port: int, cgi_dir: Path, cgi_bin: Path, extra_args: str = "") -> None:
    conf.write_text(
        f"""hosts:
  "127.0.0.1:{port}":
    listen:
      port: {port}
    paths:
      "/cgi":
        file.dir: {cgi_dir}
        file.custom-handler:
          - extension: .cgi
            fastcgi.spawn:
              command: "{cgi_bin} {extra_args}"
            fastcgi.document_root: {cgi_dir}
"""
    )


def run_scenarios(srv: Path, cgi_bin: Path, work: Path) -> None:
    docroot = work / "www"
    docroot.mkdir()
    cgi_dir = docroot / "cgi"
    cgi_dir.mkdir()
    write_cgi_scripts(cgi_dir)

    port = free_port()
    conf = work / "cgi.conf"
    write_conf(conf, port, cgi_dir, cgi_bin)

    proc = subprocess.Popen(
        [str(srv), "-c", str(conf)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_port(port, proc=proc)

        # 1. Basic GET + query + custom header + authz redacted by default
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "GET",
            "/cgi/echo.cgi?foo=bar",
            headers={"X-Custom": "hello", "Authorization": "Bearer secret"},
        )
        r = conn.getresponse()
        raw = r.read()
        assert r.status == 200, f"expected 200, got {r.status}: {raw!r}"
        data = json.loads(raw)
        assert data["method"] == "GET"
        assert data["query"] == "foo=bar"
        assert data["custom"].strip() == "hello", f"expected custom='hello', got {data!r}"
        assert data["authz"] == "", f"expected redacted authz, got {data['authz']!r}"

        # 2. POST body + Content-Type + Content-Length
        body = '{"k":"v"}'
        conn.request(
            "POST",
            "/cgi/echo.cgi",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        r = conn.getresponse()
        data = json.loads(r.read())
        assert r.status == 200
        assert data["method"] == "POST"
        assert data["content_type"].strip() == "application/json"
        assert data["body"] == body

        # 3. Custom Status 201 + multi-value Set-Cookie
        conn.request("GET", "/cgi/headers.cgi")
        r = conn.getresponse()
        raw_body = r.read()
        assert r.status == 201, f"expected 201, got {r.status}"
        assert raw_body == b"created\n"
        cookies = r.headers.get_all("Set-Cookie") or []
        assert len(cookies) == 2, f"expected 2 Set-Cookie headers, got {cookies}"

        # 4. 302 Redirect
        conn.request("GET", "/cgi/redir.cgi")
        r = conn.getresponse()
        r.read()
        assert r.status == 302, f"expected 302, got {r.status}"
        assert r.getheader("Location") == "/next"

        # 5. Missing script -> 404/403/502, non-exec -> 403/502
        conn.request("GET", "/cgi/missing.cgi")
        r = conn.getresponse()
        r.read()
        assert r.status in (403, 404, 502), f"unexpected status for missing.cgi: {r.status}"

        conn.request("GET", "/cgi/noexec.cgi")
        r = conn.getresponse()
        r.read()
        assert r.status in (403, 502), f"unexpected status for noexec.cgi: {r.status}"

        # 6. Malformed CGI output -> 502
        conn.request("GET", "/cgi/bad.cgi")
        r = conn.getresponse()
        r.read()
        assert r.status in (500, 502), f"expected 500/502 for bad.cgi, got {r.status}"
        conn.close()

        # 7. Concurrent requests
        def one_req(i: int) -> str:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("GET", f"/cgi/slow.cgi?n={i}")
                resp = c.getresponse()
                assert resp.status == 200
                return resp.read().decode()
            finally:
                c.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(one_req, range(8)))
        assert results == [f"n={i}" for i in range(8)], f"concurrent mismatch: {results}"

        # 8. SIGTERM graceful drain
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5)
        assert rc == 0, f"expected rc=0 on SIGTERM, got {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    # 9. --pass-authz forwards HTTP_AUTHORIZATION
    port2 = free_port()
    conf2 = work / "cgi_authz.conf"
    write_conf(conf2, port2, cgi_dir, cgi_bin, extra_args="--pass-authz")
    proc2 = subprocess.Popen(
        [str(srv), "-c", str(conf2)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_port(port2, proc=proc2)
        conn2 = http.client.HTTPConnection("127.0.0.1", port2, timeout=5)
        conn2.request("GET", "/cgi/echo.cgi", headers={"Authorization": "Bearer secret"})
        r = conn2.getresponse()
        data = json.loads(r.read())
        conn2.close()
        assert r.status == 200
        assert data["authz"].strip() == "Bearer secret", f"expected forwarded authz, got {data['authz']!r}"
        proc2.send_signal(signal.SIGTERM)
        rc2 = proc2.wait(timeout=5)
        assert rc2 == 0, f"expected rc=0 on SIGTERM, got {rc2}"
    finally:
        if proc2.poll() is None:
            proc2.kill()
            proc2.wait()


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        srv, cgi_bin = build_binaries(work)
        run_scenarios(srv, cgi_bin, work)
    print("silly-cgi wire check passed (all 9 scenarios)")


if __name__ == "__main__":
    main()
