"""Exercise the four configuration scopes through the public foreground executable."""

import http.client
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time


SITE = """---
listen: !env SILLY_PORT
stash:
  public: &public
    file.dir: public
  types: &types
    extension: [.note, .logbook]
    silly.file: text/plain
file.custom-handler: *types
hosts:
  one.test:
    paths:
      /: *public
      /assets:
        - file.dir: primary
        - file.dir: fallback
      /private:
        file.dir: public
        file.dirlisting: OFF
    file.dirlisting: ON
    file.custom-handler:
      extension: .hostnote
      silly.file: text/css
  two.test:
    paths: !file includes/two.yml
  "*.third.test":
    paths:
      /assets:
        file.dir: third
        file.custom-handler:
          extension: default
          silly.file: text/css
file.dirlisting: OFF
...
"""

INCLUDED = """/:
  file.dir: ../second
  file.custom-handler:
    extension: .NOTE
    silly.file: application/octet-stream
"""


def check(binary, cwd, path, env, ok=True, mode="test"):
    result = subprocess.run(
        [binary, f"--mode={mode}", "-c", str(path)], cwd=cwd, env=env,
        text=True, capture_output=True, timeout=10,
    )
    assert (result.returncode == 0) == ok, result
    return result


def send(conn, host, target, method="GET", headers=None):
    conn.request(method, target, headers={"Host": host, **(headers or {})})
    response = conn.getresponse()
    return response.status, response.getheader("Content-Type"), response.read(), dict(response.getheaders())


def create_roots(site):
    files = {
        "public": {"a.note": b"one", "hello.txt": b"hello\n", "encoded.NOTE": b"encoded", "x.hostnote": b"local"},
        "primary": {"both.note": b"first"},
        "fallback": {"both.note": b"second", "fallback.note": b"fallback"},
        "second": {"a.note": b"two", "a.logbook": b"log", "a.xyz": b"unknown", "x.hostnote": b"sibling"},
        "third": {"x.xyz": b"default", "x.note": b"exact"},
    }
    for root, entries in files.items():
        folder = site / root
        folder.mkdir()
        (folder / "directory").mkdir()
        for name, content in entries.items():
            (folder / name).write_bytes(content)
    (site / "fallback" / "directory" / "fallback.txt").write_bytes(b"other")
    return files


def wait_ready(process, port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert process.poll() is None, process.communicate()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return
        except OSError:
            time.sleep(.03)
    raise AssertionError("layered worker did not bind")


def wire_checks(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        cases = [
            ("one.test", "/a.note", 200, "text/plain; charset=utf-8", b"one"),
            ("two.test", "/a.note", 200, "application/octet-stream", b"two"),
            ("two.test", "/a.logbook", 200, "text/plain; charset=utf-8", b"log"),
            ("one.test", "/assets/both.note", 200, "text/plain; charset=utf-8", b"first"),
            ("one.test", "/assets/fallback.note", 200, "text/plain; charset=utf-8", b"fallback"),
            ("unmatched.test", "/encoded%2eNOTE?x=.txt", 200, "text/plain; charset=utf-8", b"encoded"),
            ("sub.third.test", "/assets/x.xyz", 200, "text/css; charset=utf-8", b"default"),
            ("sub.third.test", "/assets/x.note", 200, "text/plain; charset=utf-8", b"exact"),
        ]
        for _ in range(4):
            for host, target, status, media, expected in cases:
                actual = send(conn, host, target)
                assert actual[:3] == (status, media, expected), (host, target, actual)
        assert send(conn, "one.test", "/x.hostnote")[:3] == (200, "text/css; charset=utf-8", b"local")
        assert send(conn, "two.test", "/x.hostnote")[:3] == (200, "application/octet-stream", b"sibling")
        listing = send(conn, "one.test", "/assets/directory/")
        assert listing[0] == 200 and b"fallback.txt" not in listing[2]
        assert send(conn, "two.test", "/a.xyz")[:3] == (200, "application/octet-stream", b"unknown")
        assert send(conn, "sub.third.test", "/a.note")[0] == 404
        assert send(conn, "one.test", "/assets/a.note")[0] == 404
        assert send(conn, "one.test", "/directory/")[0] == 200
        assert send(conn, "one.test", "/private/directory/")[0] == 404
        assert send(conn, "two.test", "/directory/")[0] == 404
        status, media, body, headers = send(conn, "two.test", "/a.note", "HEAD")
        assert (status, media, body) == (200, "application/octet-stream", b"")
        assert headers["Content-Length"] == "3"
        assert send(conn, "one.test", "/a.note", headers={"Range": "bytes=0-1"})[:3] == (
            206, "text/plain; charset=utf-8", b"on"
        )
        tag = send(conn, "one.test", "/a.note")[3]["ETag"]
        assert send(conn, "one.test", "/a.note", headers={"If-None-Match": tag})[0] == 304
    finally:
        conn.close()


def layered_checks(binary):
    with tempfile.TemporaryDirectory(prefix="silly-layered-") as directory:
        base = Path(directory)
        cwd = base / "cwd"
        cwd.mkdir()
        site = base / "site"
        site.mkdir()
        files = create_roots(site)
        includes = cwd / "includes"
        includes.mkdir()
        included = includes / "two.yml"
        # !file is CWD-relative. Resource paths are relative to the defining document.
        included.write_text(INCLUDED.replace("../second", "../../site/second"))
        path = site / "silly.conf"
        path.write_text(SITE)
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            port = occupied.getsockname()[1]
            env = dict(os.environ, SILLY_PORT=str(port))
            check(binary, cwd, path, env)
            assert "bind" in check(binary, cwd, path, env, False, "worker").stderr
            path.write_text(SITE.replace("file.dir: third", "file.dir: missing"))
            for mode in ("test", "worker"):
                assert "bind" not in check(binary, cwd, path, env, False, mode).stderr
            path.write_text(SITE)
        included.write_text(INCLUDED.replace("../second", "../../site/missing"))
        for mode in ("test", "worker"):
            error = check(binary, cwd, path, env, False, mode).stderr
            assert "includes/two.yml:2:" in error and "included from" in error
            assert "bind" not in error
        with socket.socket() as released:
            released.bind(("127.0.0.1", port))
        included.write_text(INCLUDED.replace("../second", "../../site/second"))
        process = subprocess.Popen(
            [binary, "-c", str(path)], cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        try:
            wait_ready(process, port)
            path.write_text("not the prepared configuration")
            included.write_text("not the prepared include")
            for root in files:
                (site / root).rename(site / f"old-{root}")
                (site / root).mkdir()
            wire_checks(port)
            process.send_signal(signal.SIGTERM)
            assert process.communicate(timeout=10) and process.returncode == 0
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
    print("layered executable: 32 pinned-root persistent requests and four scope responses passed")
