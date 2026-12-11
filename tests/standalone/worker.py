import copy
import grp
import pwd
import stat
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
from fixture_support.directives import expected_directives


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


def launch(binary, cwd, path, port, context=None, env=None):
    process = subprocess.Popen([binary, "--conf", str(path)], cwd=cwd,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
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
    assert invoke(binary, cwd, "--list-directives", env=report_env).splitlines() == expected_directives()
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
                 ("--help", "--unknown"), ("--check-bind",), ("--check-bind", "-m", "worker"), ("--check-bind", "-t", "--help"), ("--mode=unknown",), ("-m", "worker", "-t")):
        invoke(binary, cwd, *args, ok=False)
    for mode in ("master", "daemon"):
        invoke(binary, cwd, f"--mode={mode}", ok=False, contains="silly.conf")
    invoke(binary, cwd, "-t", ok=False, contains="silly.conf")


def invalid_config_checks(binary, cwd, path, valid):
    fixtures = [
        b'{', b'listen: 8080', b'{"listen":1,"listen":2}',
        b'{"listen":1,"l\\u0069sten":2}',
    ]
    changes = [
        ("listen", {"host": "bad host", "port": 8080}),
        ("listen", {"host": "a..b", "port": 8080}),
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


def endpoint_checks(binary, cwd, site, path, context):
    library = site / ("listener_observation.dylib" if sys.platform == "darwin" else "listener_observation.so")
    source = Path(__file__).with_name("listener_observation.c").resolve()
    flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC", "-ldl"]
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", *flags, str(source), "-o", str(library)], check=True)
    event_file = site / "listener-events"
    preload = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
    env = dict(os.environ, **{preload: str(library), "SILLY_LISTENER_OBSERVATIONS": str(event_file)})
    second = site / "second"
    second.mkdir()
    (second / "hello.txt").write_bytes(b"second\n")
    families = ["127.0.0.1"]
    try:
        with socket.socket(socket.AF_INET6) as test:
            test.bind(("::1", 0))
        families.append("::1")
    except OSError:
        print("IPv6 loopback unavailable")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = {"listen": port, "hosts": {
        "one.test": {"paths": {"/": {"file.dir": "public"}}},
        "two.test": {"paths": {"/": {"file.dir": "second"}}}}}
    for host in ("localhost", "unresolved.invalid"):
        config["listen"] = {"host": host, "port": port}
        write_config(path, config)
        event_file.write_bytes(b"")
        invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK", env=env)
        assert event_file.read_bytes() == b""
    invalid = copy.deepcopy(config)
    invalid["hosts"]["one.test"]["paths"]["/"]["file.dir"] = "missing"
    write_config(path, invalid)
    event_file.write_bytes(b"")
    invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, env=env)
    assert event_file.read_bytes() == b""
    config["listen"] = {"host": "localhost", "port": port}
    write_config(path, config)
    event_file.write_bytes(b"")
    invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), contains="configuration OK", env=env)
    startup = event_file.read_bytes()
    assert startup.count(b"r") == 1 and startup.count(b"b") >= 1, startup
    event_file.write_bytes(b"")
    process = launch(binary, cwd, path, port, env=env)
    try:
        startup = event_file.read_bytes()
        assert startup.count(b"r") == 1 and startup.count(b"b") >= 1, startup
        eligible = list(dict.fromkeys(row[4][0] for row in socket.getaddrinfo(
            "localhost", port, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP,
            socket.AI_PASSIVE | socket.AI_NUMERICSERV | socket.AI_ADDRCONFIG)))
        assert startup.count(b"b") == len(eligible), (startup, eligible)
        for address in eligible:
            for _ in range(16):
                conn = http.client.HTTPConnection(address, port, timeout=3)
                try:
                    for host, body in (("one.test", b"hello\n"), ("two.test", b"second\n")):
                        conn.request("GET", "/hello.txt", headers={"Host": host})
                        response = conn.getresponse()
                        assert response.status == 200 and response.read() == body
                finally:
                    conn.close()
        assert event_file.read_bytes() == startup
        stop(process, signal.SIGTERM)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    config["listen"] = port
    write_config(path, config)
    if len(families) == 2:
        with socket.socket(socket.AF_INET6) as occupied:
            occupied.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            occupied.bind(("::", port))
            occupied.listen()
            invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK")
            invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, contains="1/2 acquired")
            invoke(binary, cwd, "-c", str(path), ok=False, contains="1/2 acquired")
            include = cwd / "listener.yml"
            include.write_text(f"port: {port}\n")
            path.write_text("listen: !file listener.yml\nhosts: {one.test: {paths: {/: {file.dir: public}}}}")
            invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, contains="included from")
            write_config(path, config)
            with socket.socket() as released:
                released.bind(("127.0.0.1", port))
    for tls in (False, True):
        config["listen"] = {"port": port, "ssl": {"certificate-file": "server.pem", "key-file": "server.key"}} if tls else port
        write_config(path, config)
        invoke(binary, cwd, "--check-bind", "--mode=test", "-c", str(path), contains="configuration OK")
        event_file.write_bytes(b"")
        process = launch(binary, cwd, path, port, context=context if tls else None, env=env)
        startup = event_file.read_bytes()
        assert startup.count(b"r") == 0 and startup.count(b"b") == len(families), startup
        try:
            for address in families:
                for _ in range(8):
                    sock = socket.create_connection((address, port), timeout=3)
                    if tls:
                        sock = context.wrap_socket(sock, server_hostname="localhost")
                    conn = http.client.HTTPConnection("localhost", port, timeout=3)
                    conn.sock = sock
                    try:
                        for host, body in (("one.test", b"hello\n"), ("two.test", b"second\n"), ("fallback.test", b"hello\n")):
                            conn.request("GET", "/hello.txt", headers={"Host": host})
                            response = conn.getresponse()
                            assert response.status == 200 and response.read() == body
                    finally:
                        conn.close()
            assert event_file.read_bytes() == startup
            stop(process, signal.SIGTERM)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
    if len(families) == 2:
        for selected, excluded in (("127.0.0.1", "::1"), ("::1", "127.0.0.1")):
            config["listen"] = {"host": selected, "port": port}
            write_config(path, config)
            event_file.write_bytes(b"")
            process = subprocess.Popen([binary, "-c", str(path)], cwd=cwd, env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 10
                while True:
                    assert process.poll() is None, process.communicate()
                    try:
                        conn = http.client.HTTPConnection(selected, port, timeout=1)
                        conn.request("GET", "/hello.txt", headers={"Host": "two.test"})
                        response = conn.getresponse()
                        assert response.status == 200 and response.read() == b"second\n"
                        conn.close()
                        break
                    except OSError:
                        assert time.monotonic() < deadline
                        time.sleep(.03)
                try:
                    with socket.create_connection((excluded, port), timeout=.3):
                        raise AssertionError("unconfigured family bound")
                except OSError:
                    pass
                assert event_file.read_bytes() == b"rb"
                stop(process, signal.SIGTERM)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
    print("wildcard shared hosts, rollback and TLS families:", families)


def unix_retirement_checks(binary, cwd, path, socket_path):
    for replacement in ("missing", "file", "socket"):
        process = subprocess.Popen([binary, "-c", str(path)], cwd=cwd,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        saved_path = socket_path.with_name("previous.sock")
        replacement_socket = None
        try:
            deadline = time.monotonic() + 10
            while True:
                assert process.poll() is None, process.communicate()
                try:
                    with socket.socket(socket.AF_UNIX) as probe:
                        probe.settimeout(1)
                        probe.connect(str(socket_path))
                    break
                except OSError:
                    assert time.monotonic() < deadline
                    time.sleep(.03)
            socket_path.rename(saved_path)
            if replacement == "file":
                socket_path.write_text("operator file")
            elif replacement == "socket":
                replacement_socket = socket.socket(socket.AF_UNIX)
                replacement_socket.bind(str(socket_path))
                replacement_socket.listen()
                assert socket_path.stat().st_ino != saved_path.stat().st_ino
            stop(process, signal.SIGTERM)
            assert saved_path.exists()
            if replacement == "file":
                assert socket_path.read_text() == "operator file"
            elif replacement == "socket":
                assert stat.S_ISSOCK(socket_path.stat().st_mode)
            else:
                assert not socket_path.exists()
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
            if replacement_socket is not None:
                replacement_socket.close()
            socket_path.unlink(missing_ok=True)
            saved_path.unlink(missing_ok=True)


def unix_checks(binary, cwd, site, path, context):
    owner = pwd.getpwuid(os.getuid())
    group = grp.getgrgid(owner.pw_gid)
    run_dir = cwd / "run"
    run_dir.mkdir(mode=0o700)
    relative = "run/http.sock"
    socket_path = cwd / relative
    config = {"listen": {"type": "unix", "port": relative}, "hosts": {
        "one.test": {"paths": {"/": {"file.dir": "public"}}},
        "two.test": {"paths": {"/": {"file.dir": "second"}}}}}
    library = site / ("listener_observation.dylib" if sys.platform == "darwin" else "listener_observation.so")
    event_file = site / "listener-events"
    preload = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
    env = dict(os.environ, **{preload: str(library), "SILLY_LISTENER_OBSERVATIONS": str(event_file)})

    def connect(tls=False):
        connection = http.client.HTTPConnection("localhost", timeout=3)
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(3)
        try:
            sock.connect(str(socket_path))
            connection.sock = context.wrap_socket(sock, server_hostname="localhost") if tls else sock
        except BaseException:
            sock.close()
            raise
        return connection

    def get(conn, host, expected):
        conn.request("GET", "/hello.txt", headers={"Host": host})
        response = conn.getresponse()
        assert response.status == 200 and response.read() == expected
        assert conn.sock is not None

    for settings in ({}, {"owner": owner.pw_name}, {"owner": owner.pw_name, "group": group.gr_name,
                    "permission": 660}, {"permission": 0}):
        config["listen"] = {"type": "unix", "port": relative, **settings}
        write_config(path, config)
        event_file.write_bytes(b"")
        invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK", env=env)
        assert event_file.read_bytes() == b"" and not socket_path.exists()
        result = subprocess.run([binary, "-t", "--check-bind", "-c", str(path)], cwd=cwd,
                                capture_output=True, timeout=10, umask=0o077)
        assert result.returncode == 0, result
        assert not socket_path.exists()
        process = subprocess.Popen([binary, "-c", str(path)], cwd=cwd, umask=0o077,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while not socket_path.exists():
                assert process.poll() is None, process.communicate()
                assert time.monotonic() < deadline
                time.sleep(.03)
            expected_mode = {660: 0o660, 0: 0}.get(settings.get("permission"), 0o700)
            parent = run_dir.stat()
            default_gid = parent.st_gid if sys.platform == "darwin" or parent.st_mode & stat.S_ISGID else os.getgid()
            expected_gid = owner.pw_gid if "owner" in settings else default_gid
            while True:
                info = socket_path.stat()
                if stat.S_IMODE(info.st_mode) == expected_mode and info.st_gid == expected_gid:
                    break
                assert process.poll() is None, process.communicate()
                assert time.monotonic() < deadline
                time.sleep(.03)
            assert stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
            assert info.st_gid == expected_gid, info
            stop(process, signal.SIGTERM)
            assert not socket_path.exists()
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    for field in ("owner", "group"):
        config["listen"] = {"type": "unix", "port": relative, "owner": owner.pw_name}
        config["listen"][field] = "silly-account-fixture-does-not-exist"
        write_config(path, config)
        invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK")
        invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, contains=field + " lookup")
        assert not socket_path.exists()

    config["listen"] = {"type": "unix", "port": "missing/http.sock"}
    write_config(path, config)
    invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK")
    invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, contains="parent open")

    config["listen"] = {"type": "unix", "port": relative, "owner": owner.pw_name,
                        "group": group.gr_name, "permission": "0660"}
    write_config(path, config)
    socket_path.write_text("ordinary file")
    invoke(binary, cwd, "-t", "-c", str(path), contains="configuration OK")
    invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, contains="bind failed")
    assert socket_path.read_text() == "ordinary file"
    socket_path.unlink()
    socket_path.symlink_to(site / "public" / "hello.txt")
    invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, contains="bind failed")
    assert socket_path.is_symlink()
    socket_path.unlink()
    socket_path.mkdir()
    invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, contains="bind failed")
    assert socket_path.is_dir()
    socket_path.rmdir()

    for tls in (False, True, False):
        if tls:
            config["listen"]["ssl"] = {"certificate-file": "server.pem", "key-file": "server.key"}
        else:
            config["listen"].pop("ssl", None)
        write_config(path, config)
        event_file.write_bytes(b"")
        process = subprocess.Popen([binary, "-c", str(path)], cwd=cwd, env=env, umask=0o077,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while True:
                assert process.poll() is None, process.communicate()
                try:
                    conn = connect(tls)
                    break
                except OSError:
                    assert time.monotonic() < deadline
                    time.sleep(.03)
            startup = event_file.read_bytes()
            assert startup.count(b"r") == 0 and startup.count(b"b") == 1, startup
            assert startup.count(b"u") == startup.count(b"g") == 1, startup
            assert startup.count(b"i") == 3 and startup.count(b"o") == startup.count(b"m") == 1, startup
            info = socket_path.stat()
            assert stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o660, info
            assert info.st_uid == owner.pw_uid and info.st_gid == group.gr_gid
            try:
                for number in range(32):
                    get(conn, "one.test" if number % 2 == 0 else "two.test",
                        b"hello\n" if number % 2 == 0 else b"second\n")
                assert event_file.read_bytes() == startup
                invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), ok=False, contains="bind failed")
                get(conn, "two.test", b"second\n")
            finally:
                conn.close()
            stop(process, signal.SIGTERM)
            assert not socket_path.exists()
            assert event_file.read_bytes() == startup + b"id", event_file.read_bytes()
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
    unix_retirement_checks(binary, cwd, path, socket_path)
    print("Unix listener: setup 1 user/1 group/1 bind/3 identity/1 chown/1 chmod; 32 requests unchanged; cleanup 1 identity/1 unlink")


def run(binary, credentials, helper, consumer):
    command = ["otool", "-L", consumer] if sys.platform == "darwin" else ["ldd", consumer]
    linked = subprocess.run(command, text=True, capture_output=True, check=True, timeout=10).stdout
    assert "libssl" not in linked and "libcrypto" not in linked, linked
    with tempfile.TemporaryDirectory(prefix="silly-standalone-", dir="/tmp") as directory:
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
            invoke(binary, cwd, "--check-bind", "-t", "-c", str(path), ok=False, contains="0/1 acquired")
            invalid_config_checks(binary, cwd, path, config)
            write_config(path, config)
        invoke(binary, cwd, "-t", "--check-bind", "-c", str(path), contains="configuration OK")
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
        endpoint_checks(binary, cwd, site, path, context)
        unix_checks(binary, cwd, site, path, context)
    layered_checks(binary)
    proxy_protocol_checks(binary, credentials)
    print("standalone executable CLI, pinned roots, HTTP/TLS, offline validation, and signals passed")


def proxy_protocol_checks(binary, credentials):
    import struct
    with tempfile.TemporaryDirectory() as raw_root:
        site = Path(raw_root)
        public = site / "public"
        public.mkdir()
        (public / "hello.txt").write_bytes(b"hello\n")
        for name in ("server.pem", "server.key", "ca.pem"):
            (site / name).write_bytes((credentials / name).read_bytes())
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        conf = site / "proxy.conf"
        write_config(conf, {
            "listen": {"host": "127.0.0.1", "port": port, "proxy-protocol": "ON"},
            "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}},
        })
        invoke(binary, site, "-t", "-c", str(conf), contains="configuration OK")
        proc = subprocess.Popen([binary, "--mode=master", "--conf", str(conf)], cwd=site,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1) as s:
                        s.sendall(b"PROXY TCP4 203.0.113.88 127.0.0.1 1111 80\r\nGET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        data = b""
                        while True:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                        assert b"200 OK" in data and data.endswith(b"hello\n"), data
                        break
                except OSError:
                    assert time.monotonic() < deadline and proc.poll() is None
                    time.sleep(0.05)

            v2_hdr = (
                b"\r\n\r\n\x00\r\nQUIT\n"
                + bytes([0x21, 0x11])
                + struct.pack("!H", 12)
                + socket.inet_aton("198.51.100.77")
                + socket.inet_aton("127.0.0.1")
                + struct.pack("!HH", 2222, port)
            )
            with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                s.sendall(v2_hdr + b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                data = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                assert b"200 OK" in data and data.endswith(b"hello\n"), data

            with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                s.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
                assert s.recv(4096) == b""

            proc.send_signal(signal.SIGHUP)
            reload_deadline = time.monotonic() + 5
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                        s.sendall(b"PROXY TCP4 203.0.113.89 127.0.0.1 3333 80\r\nGET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        data = b""
                        while True:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                        assert b"200 OK" in data and data.endswith(b"hello\n"), data
                        break
                except OSError:
                    assert time.monotonic() < reload_deadline and proc.poll() is None
                    time.sleep(0.05)
            stop(proc, signal.SIGTERM)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()

        write_config(conf, {
            "listen": {
                "host": "127.0.0.1",
                "port": port,
                "proxy-protocol": "ON",
                "ssl": {"certificate-file": "server.pem", "key-file": "server.key"},
            },
            "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}},
        })
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(site / "ca.pem"))
        proc = subprocess.Popen([binary, "--mode=master", "--conf", str(conf)], cwd=site,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
                        obj = ctx.wrap_bio(inc, out, server_hostname="localhost")
                        try:
                            obj.do_handshake()
                        except ssl.SSLWantReadError:
                            pass
                        s.sendall(b"PROXY TCP4 203.0.113.99 127.0.0.1 5555 443\r\n" + out.read())
                        while True:
                            try:
                                obj.do_handshake()
                                break
                            except ssl.SSLWantReadError:
                                data = out.read()
                                if data:
                                    s.sendall(data)
                                chunk = s.recv(4096)
                                assert chunk
                                inc.write(chunk)
                        obj.write(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        s.sendall(out.read())
                        resp = b""
                        while True:
                            try:
                                chunk = obj.read(4096)
                                if not chunk:
                                    break
                                resp += chunk
                            except ssl.SSLWantReadError:
                                wire = s.recv(4096)
                                if not wire:
                                    break
                                inc.write(wire)
                            except ssl.SSLEOFError:
                                break
                        assert b"200 OK" in resp and resp.endswith(b"hello\n"), resp
                        break
                except OSError:
                    assert time.monotonic() < deadline and proc.poll() is None
                    time.sleep(0.05)

            with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                s.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
                assert s.recv(4096) == b""
            stop(proc, signal.SIGTERM)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()), Path(sys.argv[2]).resolve(), str(Path(sys.argv[3]).resolve()),
        str(Path(sys.argv[4]).resolve()))
