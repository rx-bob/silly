import http.client
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def reserve_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def config(port, maximum=8, roots=1, tls=False, unix_path=None):
    listen = {"type": "unix", "port": unix_path} if unix_path else {"host": "127.0.0.1", "port": port}
    if tls:
        listen["ssl"] = {"certificate-file": "server.pem", "key-file": "server.key"}
    actions = [{"file.dir": "public"} for _ in range(roots)]
    return {
        "listen": listen,
        "max-connections": maximum,
        "hosts": {"localhost": {"paths": {"/": actions}}},
    }


def write_config(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def limit_child(soft, hard):
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def finite_limit(value, cap):
    if value == resource.RLIM_INFINITY or value < 0:
        return cap
    return min(value, cap)


def descriptor_target(additional, occupied):
    found = 0
    fd = 0
    while found < additional:
        if fd not in occupied:
            found += 1
        fd += 1
    return fd


def run_limited(binary, args, cwd, soft, hard, env=None, pass_fds=(), timeout=12):
    result = subprocess.run([binary, *args], cwd=cwd, env=env, pass_fds=pass_fds,
                            preexec_fn=lambda: limit_child(soft, hard), capture_output=True,
                            text=True, timeout=timeout)
    return result


def start_limited(binary, args, cwd, soft, hard, env=None, pass_fds=()):
    return subprocess.Popen([binary, *args], cwd=cwd, env=env, pass_fds=pass_fds,
                            preexec_fn=lambda: limit_child(soft, hard),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def observer_env(binary, library, event_fd, listener_events, ranges=""):
    preload = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
    env = dict(os.environ)
    env[preload] = str(library)
    env["SILLY_DESCRIPTOR_EVENTS_FD"] = str(event_fd)
    env["SILLY_DESCRIPTOR_BINARY"] = str(binary)
    env["SILLY_LISTENER_OBSERVATIONS"] = str(listener_events)
    if ranges:
        env["SILLY_DESCRIPTOR_RANGES"] = ranges
    return env


def build_observer(binary, directory):
    suffix = ".dylib" if sys.platform == "darwin" else ".so"
    library = directory / ("listener_observation" + suffix)
    source = (Path(__file__).parent.parent / "listener_observation.c").resolve()
    flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC", "-ldl"]
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", *flags, str(source), "-o", str(library)], check=True)
    return library, descriptor_ranges(binary)


def descriptor_ranges(binary):
    if sys.platform == "darwin":
        return ""
    symbols = subprocess.run(["nm", "-an", str(binary)], capture_output=True, text=True, check=True).stdout
    text = []
    wanted = {"silly_descriptor_get", "silly_descriptor_set", "silly_descriptor_slot"}
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[-2] in ("T", "t"):
            try:
                text.append((int(fields[0], 16), fields[-1]))
            except ValueError:
                pass
    headers = subprocess.run(["readelf", "-lW", str(binary)], capture_output=True, text=True, check=True).stdout
    loads = []
    for line in headers.splitlines():
        fields = line.split()
        if fields and fields[0] == "LOAD" and len(fields) >= 3:
            loads.append(int(fields[2], 16))
    if not loads:
        raise AssertionError("could not find ELF load base")
    base = min(loads)
    ranges = []
    for index, (start, name) in enumerate(text):
        if name not in wanted:
            continue
        end = next((address for address, _ in text[index + 1:] if address > start), start + 1)
        ranges.append(f"{name}={start - base:x}:{end - base:x}")
    if {entry.split("=", 1)[0] for entry in ranges} != wanted:
        raise AssertionError(("missing descriptor ABI ranges", ranges))
    return " ".join(ranges)


def rows(path):
    if not path.exists():
        return []
    return [tuple(map(int, line.split()[1:])) + (line.split()[0],)
            for line in path.read_text().splitlines()]


def reset_events(fd, event_path, listener_path):
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    event_path.write_bytes(b"")
    listener_path.write_bytes(b"")


def await_http(process, port, context=None, host="127.0.0.1"):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert process.poll() is None, process.communicate()
        connection = (http.client.HTTPSConnection("localhost", port, context=context, timeout=1)
                      if context else http.client.HTTPConnection(host, port, timeout=1))
        try:
            connection.request("GET", "/hello.txt")
            response = connection.getresponse()
            body = response.read()
            if response.status == 200 and body == b"hello\n":
                return connection
        except (OSError, http.client.HTTPException):
            pass
        connection.close()
        time.sleep(.03)
    raise AssertionError("limited worker did not become ready")


def stop(process):
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
    output = process.communicate(timeout=10)
    assert process.returncode == 0, (process.returncode, output)


def http_request(port, host="127.0.0.1"):
    connection = http.client.HTTPConnection(host, port, timeout=3)
    try:
        connection.request("GET", "/hello.txt")
        response = connection.getresponse()
        result = response.status, response.read()
        return result
    finally:
        connection.close()


def uninstrumented_raise(binary, cwd, path, port):
    before = resource.getrlimit(resource.RLIMIT_NOFILE)
    hard = finite_limit(before[1], 256)
    soft = min(16, hard)
    if hard <= 64:
        raise AssertionError(("parent hard limit too low for executable test", before))
    write_config(path, config(port, maximum=8, roots=20))
    process = start_limited(binary, ["--conf", str(path)], cwd, soft, hard)
    try:
        connection = await_http(process, port)
        for _ in range(3):
            connection.request("GET", "/hello.txt")
            response = connection.getresponse()
            assert response.status == 200 and response.read() == b"hello\n"
        connection.close()
        stop(process)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    assert resource.getrlimit(resource.RLIMIT_NOFILE) == before


def limit_event_checks(binary, cwd, path, port, library, event_fd, event_path, listener_path, ranges):
    parent_limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    hard = finite_limit(parent_limits[1], 256)
    soft = min(16, hard)
    if hard <= 64:
        raise AssertionError(("parent hard limit too low for descriptor checks", parent_limits))
    config_path = config(port, maximum=8, roots=1)
    write_config(path, config_path)
    env = observer_env(binary, library, event_fd, listener_path, ranges)
    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-t", "-c", str(path)], cwd, soft, hard, env, (event_fd,))
    assert result.returncode == 0 and b"configuration OK" in result.stdout.encode(), result
    assert event_path.read_bytes() == b"", event_path.read_bytes()

    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-t", "--check-bind", "-c", str(path)], cwd,
                         soft, hard, env, (event_fd,))
    assert result.returncode == 0, result
    observed = rows(event_path)
    gets = [row for row in observed if row[-1] == "g"]
    sets = [row for row in observed if row[-1] == "s"]
    probes = [row for row in observed if row[-1] == "p"]
    assert len(gets) == 2 and len(sets) == 1, observed
    initial = gets[0]
    final = gets[-1]
    set_call = sets[0]
    assert initial[:2] == (0, soft) and initial[2] == hard, observed
    target = descriptor_target(35, {0, 1, 2, event_fd})
    assert set_call[:2] == (0, target) and set_call[2] == hard, observed
    assert final[:2] == (0, target) and final[2] == hard, observed
    assert [row[1] for row in probes] == list(range(target)), observed
    assert listener_path.read_bytes().count(b"b") == 1, listener_path.read_bytes()
    assert resource.getrlimit(resource.RLIMIT_NOFILE) == parent_limits

    default_config = config(port, maximum=16, roots=1)
    del default_config["max-connections"]
    write_config(path, default_config)
    default_target = descriptor_target(43, {0, 1, 2, event_fd})
    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-t", "--check-bind", "-c", str(path)], cwd,
                         default_target, hard, env, (event_fd,))
    assert result.returncode == 0, result
    default_rows = rows(event_path)
    default_gets = [row for row in default_rows if row[-1] == "g"]
    default_sets = [row for row in default_rows if row[-1] == "s"]
    default_probes = [row for row in default_rows if row[-1] == "p"]
    assert len(default_gets) == 1 and not default_sets, default_rows
    assert default_gets[0][1:] == (default_target, hard, "g"), default_rows
    assert [row[1] for row in default_probes] == list(range(default_target)), default_rows

    reset_events(event_fd, event_path, listener_path)
    for report in ("--version", "--list-directives"):
        result = subprocess.run([binary, report], cwd=cwd, env=env, pass_fds=(event_fd,),
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result
        assert event_path.read_bytes() == b"", (report, event_path.read_bytes())

    reset_events(event_fd, event_path, listener_path)
    write_config(path, config(port, maximum=8, roots=20))
    result = run_limited(binary, ["-t", "--check-bind", "-c", str(path)], cwd,
                         soft, hard, env, (event_fd,))
    assert result.returncode == 0, result
    many_root_rows = rows(event_path)
    many_root_sets = [row for row in many_root_rows if row[-1] == "s"]
    many_root_gets = [row for row in many_root_rows if row[-1] == "g"]
    many_root_target = descriptor_target(54, {0, 1, 2, event_fd})
    assert len(many_root_sets) == 1 and many_root_sets[0][1] == many_root_target, many_root_rows
    assert len(many_root_gets) == 2, many_root_rows
    assert listener_path.read_bytes().count(b"b") == 1, listener_path.read_bytes()
    write_config(path, config(port, maximum=8, roots=1))

    reset_events(event_fd, event_path, listener_path)
    process = start_limited(binary, ["-c", str(path)], cwd, soft, hard, env, (event_fd,))
    try:
        connection = await_http(process, port)
        startup = event_path.read_bytes()
        startup_rows = rows(event_path)
        gets = [row for row in startup_rows if row[-1] == "g"]
        sets = [row for row in startup_rows if row[-1] == "s"]
        assert len(gets) == 2 and len(sets) == 1, startup_rows
        assert gets[0][1:] == (soft, hard, "g"), startup_rows
        assert sets[0][1:] == (target, hard, "s"), startup_rows
        for _ in range(32):
            connection.request("GET", "/hello.txt")
            response = connection.getresponse()
            assert response.status == 200 and response.read() == b"hello\n"
        connection.close()
        for _ in range(32):
            assert http_request(port) == (200, b"hello\n")
        assert event_path.read_bytes() == startup, (startup_rows, rows(event_path))
        stop(process)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    assert resource.getrlimit(resource.RLIMIT_NOFILE) == parent_limits


def inherited_descriptor_check(binary, cwd, path, library, event_fd, event_path, listener_path, ranges):
    parent_limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    hard = finite_limit(parent_limits[1], 256)
    if hard <= 64:
        raise AssertionError(("parent hard limit too low for inherited descriptor check", parent_limits))
    port = reserve_port()
    write_config(path, config(port, maximum=8, roots=1))
    inherited = os.open("/dev/null", os.O_RDONLY)
    high_fd = fcntl.fcntl(inherited, fcntl.F_DUPFD, 25)
    try:
        env = observer_env(binary, library, event_fd, listener_path, ranges)
        reset_events(event_fd, event_path, listener_path)
        result = run_limited(binary, ["-t", "--check-bind", "-c", str(path)], cwd, 16, hard, env,
                             (event_fd, high_fd))
        assert result.returncode == 0, result
        observed = rows(event_path)
        gets = [row for row in observed if row[-1] == "g"]
        sets = [row for row in observed if row[-1] == "s"]
        probes = [row[1] for row in observed if row[-1] == "p"]
        target = descriptor_target(35, {0, 1, 2, event_fd, high_fd})
        assert probes == list(range(target)), observed
        assert len(gets) == 2 and len(sets) == 1, observed
        assert sets[0][1:] == (target, hard, "s"), observed
        assert resource.getrlimit(resource.RLIMIT_NOFILE) == parent_limits
    finally:
        os.close(high_fd)
        os.close(inherited)


def hard_rejection_checks(binary, cwd, path, library, event_fd, event_path, listener_path, ranges):
    parent_limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    hard = finite_limit(parent_limits[1], 20)
    soft = min(16, hard)
    if hard < 20:
        raise AssertionError(("parent hard limit too low for hard rejection check", parent_limits))
    port = reserve_port()
    write_config(path, config(port, maximum=8, roots=1))
    env = observer_env(binary, library, event_fd, listener_path, ranges)
    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-c", str(path)], cwd, soft, hard, env, (event_fd,))
    assert result.returncode != 0 and "insufficient hard limit" in result.stderr, result
    file_budget = int(re.search(r"additional descriptors (\d+)", result.stderr)[1])
    assert b"b" not in listener_path.read_bytes(), listener_path.read_bytes()
    observed = rows(event_path)
    assert len([row for row in observed if row[-1] == "g"]) == 1, observed
    assert not [row for row in observed if row[-1] == "s"], observed
    with socket.socket() as reuse:
        reuse.bind(("127.0.0.1", port))

    proxy = config(port, maximum=8)
    proxy["hosts"]["localhost"]["paths"]["/"] = {"proxy.reverse.url": "http://127.0.0.1:8081/app"}
    write_config(path, proxy)
    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-t", "--check-bind", "-c", str(path)], cwd, soft, hard, env, (event_fd,))
    assert result.returncode != 0 and "insufficient hard limit" in result.stderr, result
    assert int(re.search(r"additional descriptors (\d+)", result.stderr)[1]) == file_budget - 1 + 20
    assert b"b" not in listener_path.read_bytes()

    include_path = Path(str(path) + ".max-connections")
    include_path.write_text("8\n", encoding="utf-8")
    included = (f"listen: {{host: 127.0.0.1, port: {reserve_port()}}}\n"
                f"max-connections: !file {include_path}\n"
                "hosts: {localhost: {paths: {/: {file.dir: public}}}}\n")
    path.write_text(included, encoding="utf-8")
    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-t", "--check-bind", "-c", str(path)], cwd, soft, hard, env,
                         (event_fd,))
    assert result.returncode != 0 and "insufficient hard limit" in result.stderr, result
    assert str(include_path) in result.stderr and f"(included from {path}:2)" in result.stderr, result.stderr
    assert b"b" not in listener_path.read_bytes(), listener_path.read_bytes()
    assert not [row for row in rows(event_path) if row[-1] == "s"], rows(event_path)
    include_path.unlink()

    unix_path = Path(cwd) / "run" / "descriptor.sock"
    unix_path.parent.mkdir(exist_ok=True)
    write_config(path, config(0, maximum=8, roots=1, unix_path="run/descriptor.sock"))
    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-t", "--check-bind", "-c", str(path)], cwd, soft, hard, env,
                         (event_fd,))
    assert result.returncode != 0 and "insufficient hard limit" in result.stderr, result
    assert not unix_path.exists()
    assert b"b" not in listener_path.read_bytes(), listener_path.read_bytes()
    unix_path.write_text("operator-owned file", encoding="utf-8")
    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-t", "--check-bind", "-c", str(path)], cwd, soft, hard, env,
                         (event_fd,))
    assert result.returncode != 0 and "insufficient hard limit" in result.stderr, result
    assert unix_path.read_text(encoding="utf-8") == "operator-owned file"
    unix_path.unlink()
    unlimited_config = config(0, maximum=8, roots=1, unix_path="run/descriptor.sock")
    write_config(path, unlimited_config)
    process = subprocess.Popen([binary, "-c", str(path)], cwd=cwd,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 10
        while not unix_path.exists():
            assert process.poll() is None, process.communicate()
            assert time.monotonic() < deadline
            time.sleep(.03)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(3)
            client.connect(str(unix_path))
            client.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response = bytearray()
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
            assert response.startswith(b"HTTP/1.1 200 ") and b"hello\n" in response, response
        stop(process)
        assert not unix_path.exists()
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    assert resource.getrlimit(resource.RLIMIT_NOFILE) == parent_limits


def config_resolution_checks(binary, cwd, path):
    port = reserve_port()
    suffix = f"listen: {{host: 127.0.0.1, port: {port}}}\nhosts:\n  localhost:\n    paths:\n      /:\n        file.dir: public\n"
    cases = (
        "stash: &limit 8\nmax-connections: *limit\n" + suffix,
        "stash: &limits {max-connections: 8}\n<<: *limits\n" + suffix,
        "max-connections: !env SILLY_DESCRIPTOR_MAX\n" + suffix,
        "max-connections: '8'\n" + suffix,
    )
    for index, content in enumerate(cases):
        path.write_text(content, encoding="utf-8")
        env = dict(os.environ)
        env["SILLY_DESCRIPTOR_MAX"] = "8"
        result = subprocess.run([binary, "-t", "-c", str(path)], cwd=cwd, env=env,
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 0 and "configuration OK" in result.stdout, (index, result)


def injected_failure_checks(binary, cwd, path, library, event_fd, event_path, listener_path, ranges):
    parent_limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    hard = finite_limit(parent_limits[1], 256)
    if hard <= 64:
        raise AssertionError(("parent hard limit too low for injected startup checks", parent_limits))
    soft = min(16, hard)
    port = reserve_port()
    write_config(path, config(port, maximum=8))
    base_env = observer_env(binary, library, event_fd, listener_path, ranges)
    expected = {
        "query": "limit query failed",
        "inventory": "descriptor inventory failed",
        "raise": "soft limit raise failed",
        "verify": "limit confirmation failed",
        "insufficient": "limit confirmation failed",
    }
    for mode in ("worker", "check-bind"):
        for fault, diagnostic in expected.items():
            env = dict(base_env)
            env["SILLY_DESCRIPTOR_FAULT"] = fault
            args = ["-c", str(path)] if mode == "worker" else ["-t", "--check-bind", "-c", str(path)]
            reset_events(event_fd, event_path, listener_path)
            result = run_limited(binary, args, cwd, soft, hard, env, (event_fd,))
            assert result.returncode != 0 and diagnostic in result.stderr, (mode, fault, result)
            assert "configuration OK" not in result.stdout, (mode, fault, result.stdout)
            assert b"b" not in listener_path.read_bytes(), (mode, fault, listener_path.read_bytes())
            observed = rows(event_path)
            assert observed and observed[-1][-1] in ("g", "p", "s"), (mode, fault, observed)
    unix_path = Path(cwd) / "run" / "injected.sock"
    unix_path.parent.mkdir(exist_ok=True)
    write_config(path, config(0, maximum=8, unix_path="run/injected.sock"))
    env = dict(base_env)
    env["SILLY_DESCRIPTOR_FAULT"] = "query"
    reset_events(event_fd, event_path, listener_path)
    result = run_limited(binary, ["-c", str(path)], cwd, soft, hard, env, (event_fd,))
    assert result.returncode != 0 and "limit query failed" in result.stderr, result
    assert not unix_path.exists()
    assert b"b" not in listener_path.read_bytes(), listener_path.read_bytes()
    assert resource.getrlimit(resource.RLIMIT_NOFILE) == parent_limits


def tls_check(binary, cwd, path, credentials, parent_limits):
    port = reserve_port()
    for name in ("server.pem", "server.key", "ca.pem"):
        (cwd / name).write_bytes((credentials / name).read_bytes())
    write_config(path, config(port, maximum=1, tls=True))
    result = subprocess.run([binary, "-t", "--check-bind", "-c", str(path)], cwd=cwd,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result
    process = subprocess.Popen([binary, "-c", str(path)], cwd=cwd, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(cwd / "ca.pem"))
    connection = None
    try:
        connection = await_http(process, port, context=context)
        for _ in range(32):
            connection.request("GET", "/hello.txt")
            response = connection.getresponse()
            assert response.status == 200 and response.read() == b"hello\n"
        connection.close()
        stop(process)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    assert resource.getrlimit(resource.RLIMIT_NOFILE) == parent_limits


def admission_check(binary, cwd, path):
    port = reserve_port()
    settings = config(port, maximum=1)
    settings["hosts"]["second.test"] = {"paths": {"/": {"file.dir": "public"}}}
    write_config(path, settings)
    process = subprocess.Popen([binary, "-c", str(path)], cwd=cwd,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    first = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    second = socket.socket()
    try:
        first_response = None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            assert process.poll() is None, process.communicate()
            try:
                first.request("GET", "/hello.txt", headers={"Host": "localhost", "Connection": "keep-alive"})
                first_response = first.getresponse()
                if first_response.status == 200 and first_response.read() == b"hello\n":
                    break
            except (OSError, http.client.HTTPException):
                first.close()
                first = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            time.sleep(.03)
        else:
            raise AssertionError("first client never received a response")
        assert first.sock is not None
        second.settimeout(3)
        second.connect(("127.0.0.1", port))
        second.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: second.test\r\nConnection: close\r\n\r\n")
        ready, _, _ = select.select([second], [], [], .25)
        assert not ready, "second client was served while first keep-alive connection occupied pool"
        first.close()
        ready, _, _ = select.select([second], [], [], 5)
        assert ready, "second client was not served after first client closed"
        response = bytearray()
        while True:
            chunk = second.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
        assert response.startswith(b"HTTP/1.1 200 ") and response.endswith(b"hello\n"), response
        stop(process)
    finally:
        first.close()
        second.close()
        if process.poll() is None:
            process.kill()
            process.communicate()


def run(binary, credentials):
    binary = Path(binary).resolve()
    credentials = Path(credentials).resolve()
    parent_limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    with tempfile.TemporaryDirectory(prefix="silly-descriptor-worker-", dir="/tmp") as temp:
        base = Path(temp)
        cwd = base / "site"
        cwd.mkdir()
        public = cwd / "public"
        public.mkdir()
        (public / "hello.txt").write_bytes(b"hello\n")
        path = cwd / "silly.conf"
        library, ranges = build_observer(binary, base)
        event_path = base / "descriptor-events"
        listener_path = base / "listener-events"
        event_fd = os.open(event_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o600)
        os.set_inheritable(event_fd, True)
        try:
            directives = subprocess.run([str(binary), "--list-directives"], cwd=cwd,
                                        capture_output=True, text=True, timeout=10)
            assert directives.returncode == 0, directives
            expected_directives = [
                "acme",
                "crash-handler",
                "crash-handler.wait-pipe-close",
                "error-log",
                "extension",
                "file.custom-handler",
                "file.dir",
                "file.dirlisting",
                "header.add",
                "header.append",
                "header.merge",
                "header.set",
                "header.setifempty",
                "header.unset",
                "header.unsetunless",
                "hosts",
                "listen",
                "max-connections",
                "num-ocsp-updaters",
                "paths",
                "pid-file",
                "proxy.emit-missing-date-header",
                "proxy.pools",
                "proxy.reverse.url",
                "send-server-name",
                "server-name",
                "silly.file",
                "ssl-session-resumption",
                "stash",
                "user",
            ]
            if sys.platform.startswith("linux"):
                expected_directives.insert(1, "capabilities")
            assert directives.stdout.splitlines() == expected_directives
            port = reserve_port()
            config_resolution_checks(str(binary), cwd, path)
            uninstrumented_raise(str(binary), cwd, path, port)
            limit_event_checks(str(binary), cwd, path, port, library, event_fd,
                               event_path, listener_path, ranges)
            inherited_descriptor_check(str(binary), cwd, path, library, event_fd,
                                       event_path, listener_path, ranges)
            hard_rejection_checks(str(binary), cwd, path, library, event_fd,
                                  event_path, listener_path, ranges)
            injected_failure_checks(str(binary), cwd, path, library, event_fd,
                                    event_path, listener_path, ranges)
            tls_check(str(binary), cwd, path, credentials, parent_limits)
            admission_check(str(binary), cwd, path)
            assert resource.getrlimit(resource.RLIMIT_NOFILE) == parent_limits
        finally:
            os.close(event_fd)
    print("descriptor startup: real raises, hard rejection, offline mode, inherited FDs, TLS, admission and steady-state passed")


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])
