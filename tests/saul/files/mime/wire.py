#!/usr/bin/env python3
"""Live wire verification for Configurable MIME Database."""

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
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank49-impl-goose")
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "-o", str(binary)],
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
        (
            "bad-ext",
            """listen:
  host: 127.0.0.1
  port: 0
file.mime.addtypes:
  "no_dot": "text/plain"
""",
        ),
        (
            "bad-mime",
            """listen:
  host: 127.0.0.1
  port: 0
file.mime.addtypes:
  ".foo": "not-a-mime"
""",
        ),
        (
            "bad-default",
            """listen:
  host: 127.0.0.1
  port: 0
file.mime.setdefaulttype: "invalid"
""",
        ),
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


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        docroot.mkdir()
        (docroot / "sub").mkdir()

        files = {
            "hello.html": "<h1>hi</h1>\n",
            "UPPER.HTML": "<h1>HI</h1>\n",
            "style.CSS": "body{}\n",
            "data.json": '{"ok":true}\n',
            "app.wasm": "wasm-bytes-0123456789",
            "note.txt": "plain note\n",
            "custom.silly": "silly\n",
            "removed.png": "png\n",
            "unknown.xyz": "xyz\n",
            "noext": "noext\n",
            "sub/inner.txt": "inner\n",
            "sub/app.wasm": "sub-wasm\n",
        }
        for rel, content in files.items():
            (docroot / rel).write_text(content)

        binary = build_server(work)
        check_list_directives(binary)
        check_invalid_configs(binary, work)

        port = free_port()
        cfg = work / "silly.yaml"
        cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {port}
file.mime.addtypes:
  "application/x-silly": ".silly"
hosts:
  "host-a.local":
    file.mime.addtypes:
      "application/wasm": ".wasm"
      "text/x-multi":
        - ".m1"
        - ".m2"
      "text/x-obj":
        extensions: [".o1"]
        is_compressible: YES
    file.mime.removetypes:
      - ".png"
    file.mime.setdefaulttype: "application/x-host-a"
    paths:
      "/":
        file.dir: {docroot}
  "host-b.local":
    file.mime.settypes:
      "text/plain; charset=iso-8859-1": ".txt"
      "application/json": ".json"
    file.mime.setdefaulttype: "application/x-host-b"
    paths:
      "/":
        file.dir: {docroot}
      "/sub":
        file.mime.settypes: {{}}
        file.dir: {docroot / "sub"}
  "host-c.local":
    paths:
      "/":
        file.dir: {docroot}
"""
        )

        proc = subprocess.Popen(
            [str(binary), "-c", str(cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            try:
                wait_port(port)
            except RuntimeError:
                out, err = proc.communicate(timeout=2)
                raise RuntimeError(f"server failed to start:\nstdout={out.decode()}\nstderr={err.decode()}")

            checks = [
                # Host A: global + host-a addtypes, removetypes, setdefaulttype
                ("GET", "/hello.html", "host-a.local", 200, "text/html; charset=utf-8"),
                ("GET", "/UPPER.HTML", "host-a.local", 200, "text/html; charset=utf-8"),
                ("GET", "/style.CSS", "host-a.local", 200, "text/css; charset=utf-8"),
                ("GET", "/data%2eJSON", "host-a.local", 200, "application/json"),
                ("GET", "/app.wasm", "host-a.local", 200, "application/wasm"),
                ("GET", "/custom.silly", "host-a.local", 200, "application/x-silly"),
                ("GET", "/removed.png", "host-a.local", 200, "application/x-host-a"),
                ("GET", "/unknown.xyz", "host-a.local", 200, "application/x-host-a"),
                ("GET", "/noext", "host-a.local", 200, "application/x-host-a"),
                # Host B: settypes override + nested empty settypes {} + parameterized Content-Type
                ("GET", "/note.txt", "host-b.local", 200, "text/plain; charset=iso-8859-1"),
                ("GET", "/data.json", "host-b.local", 200, "application/json"),
                ("GET", "/hello.html", "host-b.local", 200, "application/x-host-b"),
                ("GET", "/sub/inner.txt", "host-b.local", 200, "application/x-host-b"),
                ("GET", "/sub/app.wasm", "host-b.local", 200, "application/x-host-b"),
                # Host C: global addtypes + file.custom-handler coexistence
                ("GET", "/hello.html", "host-c.local", 200, "text/html; charset=utf-8"),
                ("GET", "/custom.silly", "host-c.local", 200, "application/x-silly"),
                ("GET", "/unknown.xyz", "host-c.local", 200, "application/octet-stream"),
            ]

            for method, path, host, exp_status, exp_ct in checks:
                st, hdrs, _ = req(port, method, path, host)
                assert st == exp_status, f"{method} {host}{path}: status {st} != {exp_status}"
                assert hdrs.get("content-type") == exp_ct, (
                    f"{method} {host}{path}: content-type {hdrs.get('content-type')!r} != {exp_ct!r}"
                )

            # Host C custom-handler coexistence check
            st, hdrs, body = req(port, "GET", "/custom.silly", "host-c.local")
            assert st == 200 and body == b"silly\n", (st, body)

            # HEAD request
            st, hdrs, body = req(port, "HEAD", "/note.txt", "host-b.local")
            assert st == 200 and body == b""
            assert hdrs.get("content-type") == "text/plain; charset=iso-8859-1"

            # Range 206 request
            st, hdrs, body = req(
                port,
                "GET",
                "/app.wasm",
                "host-a.local",
                headers={"Range": "bytes=0-3"},
            )
            assert st == 206 and body == b"wasm", (st, body)
            assert hdrs.get("content-type") == "application/wasm"

            # ETag 304 request
            st, hdrs, _ = req(port, "GET", "/data.json", "host-b.local")
            assert st == 200 and "etag" in hdrs
            st304, _, body304 = req(
                port,
                "GET",
                "/data.json",
                "host-b.local",
                headers={"If-None-Match": hdrs["etag"]},
            )
            assert st304 == 304 and body304 == b""

            print("Configurable MIME database wire test PASSED (all 21+ checks).")
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
