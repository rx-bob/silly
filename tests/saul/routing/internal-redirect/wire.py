#!/usr/bin/env python3
import http.client
import os
import socket
import subprocess
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def main():
    env = os.environ.copy()
    env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    with tempfile.TemporaryDirectory() as tmp:
        bin_path = os.path.join(tmp, "silly-server")
        subprocess.run(
            ["goose", "build", "cmd/silly-server/main.goose", "-o", bin_path],
            cwd=ROOT, env=env, check=True,
        )
        dirs = subprocess.check_output([bin_path, "--list-directives"], text=True).splitlines()
        assert "max-reprocesses" in dirs, "missing max-reprocesses"
        assert "redirect" in dirs, "missing redirect"

        docroot = os.path.join(tmp, "www")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "hello.txt"), "w") as f:
            f.write("hello-internal-redirect")

        errlog = os.path.join(tmp, "error.log")
        port = free_port()
        cfg = os.path.join(tmp, "silly.yaml")
        with open(cfg, "w") as f:
            f.write(
                f"""error-log: {errlog}
max-reprocesses: 3
hosts:
  "127.0.0.1:{port}":
    listen:
      host: 127.0.0.1
      port: {port}
    paths:
      "/ext":
        redirect: https://example.com/new/
      "/perm":
        redirect:
          status: 301
          url: https://perm.example.com/v2?k=1
      "/int":
        redirect:
          status: 302
          internal: YES
          url: /files
      "/files":
        file.dir: {docroot}
        header.set: "X-Target: yes"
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
        subprocess.run([bin_path, "--mode=test", "-c", cfg], check=True)
        proc = subprocess.Popen([bin_path, "-c", cfg])
        try:
            wait_port(port)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/ext/a/b?x=1")
            r = conn.getresponse()
            r.read()
            assert r.status == 302, f"expected 302, got {r.status}"
            assert r.getheader("Location") == "https://example.com/new/a/b?x=1", r.getheader("Location")

            conn.request("GET", "/perm/item?m=2")
            r = conn.getresponse()
            r.read()
            assert r.status == 301, f"expected 301, got {r.status}"
            assert r.getheader("Location") == "https://perm.example.com/v2/item?k=1&m=2", r.getheader("Location")

            conn.request("GET", "/int/hello.txt")
            r = conn.getresponse()
            body = r.read().decode()
            assert r.status == 200, f"expected 200, got {r.status}"
            assert body == "hello-internal-redirect", body
            assert r.getheader("X-Target") == "yes", r.getheader("X-Target")

            conn.request("GET", "/loop1")
            r = conn.getresponse()
            r.read()
            assert r.status == 502, f"expected 502, got {r.status}"
            conn.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        with open(errlog) as f:
            log_text = f.read()
        assert "reprocess_limit_exceeded" in log_text, log_text
    print("internal-redirect wire gate passed")


if __name__ == "__main__":
    main()
