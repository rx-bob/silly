#!/usr/bin/env python3
import http.client
import os
import signal
import socket
import subprocess
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_server(out_path):
    env = os.environ.copy()
    env["CPATH"] = "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include"
    env["LIBRARY_PATH"] = "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib"
    subprocess.run(
        ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-o", out_path],
        cwd=ROOT, env=env, check=True,
    )


def run_mode_test(server_bin, yaml_text):
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write(yaml_text)
        path = f.name
    try:
        return subprocess.run(
            [server_bin, "--mode=test", "-c", path],
            capture_output=True, text=True,
        )
    finally:
        os.unlink(path)


def wait_port(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on {port}")


def test_live_wire(server_bin, td):
    docroot = os.path.join(td, "www")
    os.makedirs(docroot, exist_ok=True)
    with open(os.path.join(docroot, "index.html"), "w") as f:
        f.write("OK-INDEX")
    with open(os.path.join(docroot, "404.html"), "w") as f:
        f.write("<html><body>CUSTOM-404-PAGE</body></html>")

    port = free_port()
    cfg_path = os.path.join(td, "live.yaml")
    with open(cfg_path, "w") as f:
        f.write(f"""listen:
  host: 127.0.0.1
  port: {port}
error-doc:
  - status: 404
    url: /404.html
  - status: 405
    url: /missing-405.html
hosts:
  "127.0.0.1:{port}":
    paths:
      /:
        file.dir: {docroot}
""")

    proc = subprocess.Popen(
        [server_bin, "-c", cfg_path],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        wait_port(port)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

        conn.request("GET", "/index.html")
        r = conn.getresponse()
        body = r.read()
        assert r.status == 200 and body == b"OK-INDEX", (r.status, body)

        conn.request("GET", "/no-such-file")
        r = conn.getresponse()
        body = r.read()
        assert r.status == 404, f"expected 404, got {r.status}"
        assert body == b"<html><body>CUSTOM-404-PAGE</body></html>", body
        ct = r.getheader("Content-Type") or ""
        assert "text/html" in ct, f"expected text/html, got {ct}"
        assert r.getheader("ETag") is None, f"ETag leaked: {r.getheader('ETag')}"
        assert r.getheader("Last-Modified") is None, f"Last-Modified leaked: {r.getheader('Last-Modified')}"

        conn.request("HEAD", "/no-such-file")
        r = conn.getresponse()
        body = r.read()
        assert r.status == 404, f"expected 404 on HEAD, got {r.status}"
        assert body == b"", f"expected empty body on HEAD, got {body}"
        assert "text/html" in (r.getheader("Content-Type") or "")

        conn.request("POST", "/no-such-file", body=b"abc")
        r = conn.getresponse()
        body = r.read()
        assert r.status in (404, 405), r.status

        conn.request("GET", "/index.html")
        r = conn.getresponse()
        body = r.read()
        assert r.status == 200 and body == b"OK-INDEX", "keep-alive after POST error failed"
        conn.close()
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5)


def main():
    with tempfile.TemporaryDirectory() as td:
        server_bin = os.path.join(td, "silly-server")
        build_server(server_bin)

        out = subprocess.check_output([server_bin, "--list-directives"], text=True)
        assert "error-doc\n" in out, "error-doc missing from --list-directives"

        valid_yaml = f"""
listen:
  host: 127.0.0.1
  port: 8080
error-doc:
  - status: 404
    url: /404.html
  - status: [500, 502]
    url: /50x.html
hosts:
  "localhost:80":
    error-doc:
      status: 404
      url: /host-404.html
    paths:
      /:
        file.dir: {td}
"""
        r = run_mode_test(server_bin, valid_yaml)
        assert r.returncode == 0, f"valid error-doc config failed: {r.stderr}"

        invalid_cases = [
            "error-doc:\n  status: 200\n  url: /200.html\n",
            "error-doc:\n  status: 600\n  url: /600.html\n",
            "error-doc:\n  status: []\n  url: /empty.html\n",
            "error-doc: []\n",
            "error-doc:\n  - status: 404\n    url: /a.html\n  - status: 404\n    url: /b.html\n",
            "error-doc:\n  status: 404\n  url: http://*.example.com/404.html\n",
            "error-doc:\n  status: 404\n  url: http://unconfigured.example.com/404.html\n",
            "error-doc:\n  status: 404\n  url: /404.html\n  extra: 1\n",
        ]
        for snippet in invalid_cases:
            cfg = (
                f"listen:\n  host: 127.0.0.1\n  port: 8080\n{snippet}"
                f"hosts:\n  \"localhost:80\":\n    paths:\n      /:\n        file.dir: {td}\n"
            )
            res = run_mode_test(server_bin, cfg)
            assert res.returncode != 0, f"expected invalid config to fail:\n{snippet}"

        test_live_wire(server_bin, td)

    print("error-doc wire gate passed")


if __name__ == "__main__":
    main()
