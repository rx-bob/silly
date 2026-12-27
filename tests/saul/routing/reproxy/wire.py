#!/usr/bin/env python3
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

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on {port}")


def build_server(out_path):
    env = os.environ.copy()
    env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    p = subprocess.run(
        ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-o", out_path],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    if p.returncode != 0:
        raise RuntimeError(f"build silly-server failed:\n{p.stderr}\n{p.stdout}")


def make_backend_handler(remote_port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _handle(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            if self.path == "/off":
                self.send_response(200)
                self.send_header("X-Reproxy-URL", "/static/hello.txt")
                self.send_header("Content-Length", "3")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(b"off")
                return
            if self.path == "/internal":
                self.send_response(200)
                self.send_header("X-Reproxy-URL", "/static/hello.txt")
                self.send_header("Set-Cookie", "orig=1; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/remote-get":
                self.send_response(200)
                self.send_header("X-Reproxy-URL", f"http://127.0.0.1:{remote_port}/echo")
                self.send_header("Set-Cookie", "hop1=a; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/remote-307":
                self.send_response(307)
                self.send_header("X-Reproxy-URL", f"http://127.0.0.1:{remote_port}/echo")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/remote-308":
                self.send_response(308)
                self.send_header("X-Reproxy-URL", f"http://127.0.0.1:{remote_port}/echo")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/hop1":
                self.send_response(200)
                self.send_header("X-Reproxy-URL", "/app/hop2")
                self.send_header("Set-Cookie", "c1=1; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/hop2":
                self.send_response(200)
                self.send_header("X-Reproxy-URL", "/static/hello.txt")
                self.send_header("Set-Cookie", "c2=2; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/loop":
                self.send_response(200)
                self.send_header("X-Reproxy-URL", "/app/loop")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/invalid":
                self.send_response(200)
                self.send_header("X-Reproxy-URL", "file:///etc/passwd")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            resp = f"{self.command}:{self.path}:{body.decode('latin1')}".encode("latin1")
            self.send_response(200)
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(resp)

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_HEAD = _handle

    return Handler


def make_remote_handler():
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _handle(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            resp = f"REMOTE:{self.command}:{body.decode('latin1')}".encode("latin1")
            self.send_response(200)
            self.send_header("Set-Cookie", "rem=9; Path=/")
            self.send_header("X-Reproxy-URL", "/should-be-stripped")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(resp)

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_HEAD = _handle

    return Handler


def main():
    with tempfile.TemporaryDirectory() as td:
        server_bin = os.path.join(td, "silly-server")
        build_server(server_bin)

        out = subprocess.check_output([server_bin, "--list-directives"], text=True).splitlines()
        assert "max-delegations" in out and "reproxy" in out, "missing directives in --list-directives"
        assert out == sorted(out), "--list-directives not sorted"

        remote_port = free_port()
        app_port = free_port()
        srv_port = free_port()

        remote_srv = http.server.ThreadingHTTPServer(("127.0.0.1", remote_port), make_remote_handler())
        app_srv = http.server.ThreadingHTTPServer(("127.0.0.1", app_port), make_backend_handler(remote_port))
        threading.Thread(target=remote_srv.serve_forever, daemon=True).start()
        threading.Thread(target=app_srv.serve_forever, daemon=True).start()

        docroot = os.path.join(td, "static")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "hello.txt"), "w") as f:
            f.write("hello-reproxy")

        cfg_path = os.path.join(td, "silly.yaml")
        with open(cfg_path, "w") as f:
            f.write(f"""listen:
  host: 127.0.0.1
  port: {srv_port}
max-delegations: 3
hosts:
  "127.0.0.1:{srv_port}":
    paths:
      /off:
        reproxy: OFF
        proxy.reverse.url: http://127.0.0.1:{app_port}/off
      /app:
        reproxy: ON
        header.set: "X-Post-Reproxy: yes"
        proxy.reverse.url: http://127.0.0.1:{app_port}
      /static:
        file.dir: {docroot}
""")
        test_res = subprocess.run([server_bin, "--mode=test", "-c", cfg_path], capture_output=True, text=True)
        assert test_res.returncode == 0, f"--mode=test failed: {test_res.stderr}"

        proc = subprocess.Popen([server_bin, "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_port(srv_port)
            conn = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)

            conn.request("GET", "/off")
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200 and body == b"off"
            assert r.getheader("X-Reproxy-URL") == "/static/hello.txt"

            conn.request("GET", "/app/internal")
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200 and body == b"hello-reproxy", f"got {r.status} {body}"
            assert r.getheader("X-Reproxy-URL") is None
            cookies = r.headers.get_all("Set-Cookie") or []
            assert any("orig=1" in c for c in cookies), f"missing Set-Cookie: {cookies}"
            assert r.getheader("X-Post-Reproxy") == "yes"

            conn.request("POST", "/app/remote-get", body=b"drop-me")
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200 and body == b"REMOTE:GET:", f"got {r.status} {body}"
            assert r.getheader("X-Reproxy-URL") is None
            cookies = r.headers.get_all("Set-Cookie") or []
            assert any("hop1=a" in c for c in cookies) and any("rem=9" in c for c in cookies)

            conn.request("POST", "/app/remote-307", body=b"keep-307")
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200 and body == b"REMOTE:POST:keep-307", f"got {r.status} {body}"

            conn.request("PUT", "/app/remote-308", body=b"keep-308")
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200 and body == b"REMOTE:PUT:keep-308", f"got {r.status} {body}"

            conn.request("HEAD", "/app/internal")
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200 and body == b""

            conn.request("GET", "/app/hop1")
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200 and body == b"hello-reproxy"
            cookies = r.headers.get_all("Set-Cookie") or []
            assert any("c1=1" in c for c in cookies) and any("c2=2" in c for c in cookies)

            conn.request("GET", "/app/loop")
            r = conn.getresponse()
            _ = r.read()
            assert r.status == 502, f"expected 502 on loop, got {r.status}"
            assert r.getheader("X-Reproxy-URL") is None

            conn.request("GET", "/app/invalid")
            r = conn.getresponse()
            _ = r.read()
            assert r.status == 502, f"expected 502 on invalid url, got {r.status}"
            assert r.getheader("X-Reproxy-URL") is None

            conn.close()
        except Exception:
            proc.send_signal(signal.SIGTERM)
            _, err = proc.communicate(timeout=5)
            sys.stderr.write(f"--- silly-server stderr ---\n{err.decode('utf-8', 'replace')}\n")
            raise
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
            remote_srv.shutdown()
            app_srv.shutdown()
    print("reproxy wire check passed")


if __name__ == "__main__":
    main()
