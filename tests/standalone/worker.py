import copy
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from layered_worker import layered_checks


def invoke(binary, cwd, *args, ok=True, contains=None, excludes=None, env=None):
    result = subprocess.run([binary, *args], cwd=cwd, capture_output=True, text=True, timeout=10, env=env)
    assert (result.returncode == 0) == ok, (args, result)
    if contains:
        assert contains in (result.stdout if ok else result.stderr), result
    if not ok:
        assert result.stderr, result
    if excludes:
        assert excludes not in result.stderr, result
    return result.stdout


def configuration(port, tls=False):
    listen = {"host": "127.0.0.1", "port": port}
    if tls:
        listen["ssl"] = {"certificate-file": "server.pem", "key-file": "server.key"}
    return {"listen": listen, "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}}}


def write_config(path, config):
    path.write_text(json.dumps(config), encoding="utf-8")


def request(port, method="GET", target="/hello.txt", context=None):
    conn = (http.client.HTTPSConnection("localhost", port, context=context, timeout=3)
            if context else http.client.HTTPConnection("127.0.0.1", port, timeout=3))
    try:
        conn.request(method, target)
        response = conn.getresponse()
        return response.status, response.getheader("Content-Length"), response.read()
    finally:
        conn.close()


def raw_head(port):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
        connection.sendall(b"HEAD /hello.txt HTTP/1.1\r\nHost: ignored.example\r\nConnection: close\r\n\r\n")
        wire = b""
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                break
            wire += chunk
        header, body = wire.split(b"\r\n\r\n", 1)
        assert header.startswith(b"HTTP/1.1 200 "), wire
        assert b"content-length: 6" in header.lower(), wire
        assert not body, wire


def launch(binary, cwd, path, port, context=None):
    process = subprocess.Popen([binary, "--conf", str(path)], cwd=cwd,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 10
    try:
        while time.monotonic() < deadline:
            assert process.poll() is None, process.communicate()
            try:
                if request(port, context=context) == (200, "6", b"hello\n"):
                    return process
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(.03)
        raise AssertionError("worker never served expected file")
    except BaseException:
        process.kill()
        process.communicate()
        raise


def stop(process, signum):
    assert process.poll() is None
    process.send_signal(signum)
    try:
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0, (process.returncode, stdout, stderr)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()


def cli_checks(binary, cwd, helper):
    report_env = dict(os.environ, PATH="")
    for flag in ("-h", "--help"):
        help_text = invoke(binary, cwd, flag, contains="silly-server", env=report_env)
        for text in ("silly.conf", "worker", "test", "JSON"):
            assert text in help_text
    version = invoke(binary, cwd, "--version", contains="TLS key exchanges", env=report_env)
    assert invoke(binary, cwd, "-v", env=report_env) == version
    assert invoke(binary, cwd, "--list-directives", env=report_env).splitlines() == [
        "extension", "file.custom-handler", "file.dir", "file.dirlisting", "hosts", "listen",
        "paths", "silly.file", "stash"]
    report_groups = version.split("TLS key exchanges", 1)[1].splitlines()[1:]
    assert report_groups and sorted(set(report_groups)) == report_groups
    assert "not-a-real-tls-group" not in report_groups
    checked = subprocess.run([helper, *report_groups], capture_output=True, text=True, timeout=10)
    assert checked.returncode == 0, checked
    linked = checked.stdout.splitlines()[0]
    assert f"TLS library: {linked}" in version
    openssl = os.environ.get("OPENSSL", "openssl")
    provider = subprocess.run([openssl, "version"], capture_output=True, text=True, timeout=10)
    if provider.returncode == 0 and provider.stdout.startswith(linked):
        groups = set()
        for protocol in ("-tls1_2", "-tls1_3"):
            listed = subprocess.run([openssl, "list", "-tls-groups", protocol],
                                    capture_output=True, text=True, timeout=10)
            if listed.returncode == 0:
                groups.update(listed.stdout.strip().split(":"))
        if groups and "implemented provider groups" in version:
            assert groups == set(report_groups), (groups, report_groups)
    for args in (("-x",), ("-c",), ("--mode",), ("--conf=",), ("positional",),
                 ("--help", "--unknown"), ("--mode=unknown",), ("-m", "worker", "-t")):
        invoke(binary, cwd, *args, ok=False)
    for mode in ("master", "daemon"):
        invoke(binary, cwd, f"--mode={mode}", ok=False, contains="unsupported")
    invoke(binary, cwd, "-t", ok=False, contains="silly.conf")


def invalid_config_checks(binary, cwd, path, valid):
    fixtures = [
        b'{', b'listen: 8080', b'{"listen":1,"listen":2}',
        b'{"listen":1,"l\\u0069sten":2}',
    ]
    changes = [
        ("listen", {"host": "localhost", "port": 8080}),
        ("listen", {"host": "999.1.1.1", "port": 8080}),
        ("listen", {"host": "127.0.0.1", "port": 0}),
        ("listen", {"host": "127.0.0.1", "port": 65536}),
        ("listen", {"host": "127.0.0.1", "port": 80.1}),
        ("listen", {"host": "127.0.0.1", "port": 8080, "unknown": True}),
        ("hosts", {}),
        ("hosts", {"bad host": {"paths": {"/": {"file.dir": "public"}}}}),
        ("hosts", {"localhost": {"paths": {"/": {"file.dir": "missing"}}}}),
        ("hosts", {"localhost": {"paths": {"/": {"file.dir": "public/hello.txt"}}}}),
        ("hosts", {"localhost": {"paths": {"/": {"file.dir": ""}}}}),
        ("hosts", {"localhost": {"paths": {"/": {"file.dir": "public\0suffix"}}}}),
        ("hosts", {"localhost": {"paths": {"/": {"file.dir": "public"}}},
                   "other": {"listen": 3, "paths": {"/": {"file.dir": "public"}}}}),
        ("hosts", {"localhost": {"paths": {"/": {"file.dir": "public"},
                                          "/other": {"file.dir": "missing"}}}}),
        ("unknown", True),
        ("listen", "8080"),
        ("hosts", {"localhost": {"paths": {"/": {"file.dir": 9}}}}),
    ]
    for key, value in changes:
        config = copy.deepcopy(valid)
        config[key] = value
        fixtures.append(json.dumps(config).encode())
    for fixture in fixtures:
        path.write_bytes(fixture)
        for mode in ("test", "worker"):
            invoke(binary, cwd, f"--mode={mode}", "-c", str(path), ok=False, excludes="bind failed")
    raw = json.dumps(valid).encode()
    path.write_bytes(raw + b" " * (65536 - len(raw)))
    invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK")
    path.write_bytes(raw + b" " * (65537 - len(raw)))
    invoke(binary, cwd, "-t", "-c", str(path), ok=False)


def run(binary, credentials, helper, consumer):
    command = ["otool", "-L", consumer] if sys.platform == "darwin" else ["ldd", consumer]
    linked = subprocess.run(command, text=True, capture_output=True, check=True, timeout=10).stdout
    assert "libssl" not in linked and "libcrypto" not in linked, linked
    with tempfile.TemporaryDirectory(prefix="silly-standalone-") as directory:
        base = Path(directory)
        cwd = base / "empty"
        cwd.mkdir()
        site = base / "site"
        site.mkdir()
        public = site / "public"
        public.mkdir()
        (public / "hello.txt").write_bytes(b"hello\n")
        path = site / "silly.conf"
        cli_checks(binary, cwd, helper)
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            port = occupied.getsockname()[1]
            config = configuration(port)
            write_config(path, config)
            before = sorted(str(item.relative_to(base)) for item in base.rglob("*"))
            for args, current in ((("-t",), site), (("--test",), site),
                                  (("--mode=test", f"--conf={path}"), cwd),
                                  (("-m", "test", "-c", str(path)), cwd)):
                invoke(binary, current, *args, contains="configuration OK")
            assert before == sorted(str(item.relative_to(base)) for item in base.rglob("*"))
            invoke(binary, cwd, "-c", str(path), ok=False, contains="bind")
            invalid_config_checks(binary, cwd, path, config)
            write_config(path, config)
        process = launch(binary, cwd, path, port)
        try:
            assert request(port, "HEAD") == (200, "6", b"")
            raw_head(port)
            assert request(port, "OPTIONS")[0] in (200, 204)
            assert request(port, "POST")[0] == 405
            assert request(port, target="/missing.txt")[0] == 404
            assert request(port, target="/")[0] == 404
            path.rename(site / "previous.conf")
            path.write_text("invalid")
            public.rename(site / "previous-public")
            public.mkdir()
            (public / "hello.txt").write_bytes(b"wrong\n")
            for _ in range(32):
                assert request(port) == (200, "6", b"hello\n")
            with socket.create_connection(("127.0.0.1", port), timeout=3) as stalled:
                stalled.sendall(b"GET /hello")
                stop(process, signal.SIGTERM)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
        (public / "hello.txt").write_bytes(b"hello\n")
        path.write_text(f"listen: {port}\nhosts:\n  localhost:\n    paths:\n      /:\n        file.dir: public\n")
        invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK")
        process = launch(binary, cwd, path, port)
        stop(process, signal.SIGINT)

        for name in ("server.pem", "server.key", "ca.pem", "ca.key"):
            (site / name).write_bytes((credentials / name).read_bytes())
        tls_config = configuration(port, tls=True)
        with socket.socket() as occupied:
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            occupied.bind(("127.0.0.1", port))
            occupied.listen()
            write_config(path, tls_config)
            invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK")
            for key_file in ("missing.key", "ca.key", None):
                invalid = copy.deepcopy(tls_config)
                tls = invalid["listen"]["ssl"]
                if key_file is None:
                    del tls["key-file"]
                else:
                    tls["key-file"] = key_file
                write_config(path, invalid)
                invoke(binary, cwd, "-t", "-c", str(path), ok=False)
                invoke(binary, cwd, "-c", str(path), ok=False, excludes="bind failed")
            write_config(path, tls_config)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(site / "ca.pem"))
        process = launch(binary, cwd, path, port, context=context)
        try:
            assert request(port, "HEAD", context=context) == (200, "6", b"")
            assert request(port, target="/missing.txt", context=context)[0] == 404
            stop(process, signal.SIGTERM)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
    layered_checks(binary)
    print("standalone executable CLI, pinned roots, HTTP/TLS, offline validation, and signals passed")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()), Path(sys.argv[2]).resolve(), str(Path(sys.argv[3]).resolve()),
        str(Path(sys.argv[4]).resolve()))
