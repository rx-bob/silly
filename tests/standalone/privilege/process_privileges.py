import http.client
import os
import platform
from pathlib import Path
import pwd
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from worker import configuration, invoke, launch, request, stop, write_config


def idle_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def status(path):
    return dict(line.split(":", 1) for line in path.read_text().splitlines() if ":" in line)


def verify_threads(process, account, retained, primary_only, expected_groups=None):
    tasks = Path(f"/proc/{process.pid}/task")
    snapshots = [status(task / "status") for task in tasks.iterdir()]
    assert len(snapshots) > 1, snapshots
    for snapshot in snapshots:
        assert list(map(int, snapshot["Uid"].split())) == [account.pw_uid] * 4, snapshot
        assert list(map(int, snapshot["Gid"].split())) == [account.pw_gid] * 4, snapshot
        groups = set(map(int, snapshot["Groups"].split()))
        if primary_only:
            assert groups <= {account.pw_gid}, snapshot
        if expected_groups is not None:
            assert groups == expected_groups, snapshot
        for key in ("CapEff", "CapPrm"):
            assert int(snapshot[key], 16) == retained, snapshot
        for key in ("CapInh", "CapAmb"):
            assert int(snapshot[key], 16) == 0, snapshot
        assert int(snapshot["NoNewPrivs"]) == 1, snapshot
    return len(snapshots)


def persistent_requests(port, context=None):
    if context:
        connection = http.client.HTTPSConnection("localhost", port, context=context, timeout=3)
    else:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        active_socket = None
        for _ in range(32):
            connection.request("GET", "/hello.txt")
            result = connection.getresponse()
            assert result.status == 200 and result.read() == b"hello\n"
            assert connection.sock is not None
            if active_socket is None:
                active_socket = connection.sock
            else:
                assert connection.sock is active_socket
    finally:
        connection.close()


def termination(process, expected=0):
    process.send_signal(signal.SIGTERM)
    output, errors = process.communicate(timeout=10)
    assert (process.returncode == 0) == (expected == 0), (output, errors)
    return errors


def run(binary, credentials):
    binary = str(Path(binary).resolve())
    credentials = Path(credentials).resolve()
    linux = sys.platform.startswith("linux")
    root = os.geteuid() == 0
    if root:
        account = pwd.getpwnam("nobody")
    else:
        account = pwd.getpwuid(os.getuid())
    with tempfile.TemporaryDirectory(prefix="silly-privileges-") as directory:
        site = Path(directory)
        site.chmod(0o755)
        public = site / "public"
        public.mkdir(mode=0o755)
        (public / "hello.txt").write_bytes(b"hello\n")
        protected = public / "protected.txt"
        protected.write_bytes(b"protected fixture\n")
        protected.chmod(0o600)
        port = idle_port()
        path = site / "silly.conf"
        config = configuration(port)
        config["user"] = "no-such-silly-service-account"
        write_config(path, config)
        invoke(binary, site, "-t", "-c", str(path), contains="configuration OK")
        invoke(binary, site, "-t", "--check-bind", "-c", str(path), ok=False, contains="user:")
        invoke(binary, site, "-c", str(path), ok=False, contains="user:")
        included = site / "account.yml"
        included.write_text("no-such-silly-service-account\n")
        path.write_text(f"user: !file account.yml\nlisten: {{host: 127.0.0.1, port: {port}}}\n"
                        "hosts: {localhost: {paths: {/: {file.dir: public}}}}\n")
        invoke(binary, site, "-t", "-c", str(path), contains="configuration OK")
        for mode in ((), ("-t", "--check-bind")):
            rejected = subprocess.run([binary, *mode, "-c", str(path)], cwd=site,
                                      capture_output=True, text=True, timeout=10)
            assert rejected.returncode != 0 and "account.yml:1:" in rejected.stderr, rejected
            assert "included from" in rejected.stderr and "silly.conf:1" in rejected.stderr, rejected
        if not root and account.pw_uid != pwd.getpwnam("nobody").pw_uid:
            write_config(path, configuration(port) | {"user": "nobody"})
            invoke(binary, site, "-c", str(path), ok=False, contains="does not match launcher")
        config["user"] = "root"
        write_config(path, config)
        invoke(binary, site, "-c", str(path), ok=False, contains="privileged service account")
        config["user"] = account.pw_name
        write_config(path, config)
        invoke(binary, site, "-t", "--check-bind", "-c", str(path), contains="configuration OK")
        cases = [{}, {"user": account.pw_name}]
        if linux:
            cases.append({"user": account.pw_name, "capabilities": []})
            initial = status(Path("/proc/self/status"))
            if int(initial["CapEff"], 16) & int(initial["CapPrm"], 16) & 1024:
                cases.append({"user": account.pw_name, "capabilities": ["CAP_NET_BIND_SERVICE"]})
            else:
                write_config(path, configuration(port) | {"capabilities": ["cap_net_bind_service"]})
                invoke(binary, site, "-c", str(path), ok=False, contains="requested bind capability unavailable")
        else:
            write_config(path, configuration(port) | {"capabilities": []})
            invoke(binary, site, "-t", "-c", str(path), ok=False, contains="capabilities")
        source = Path(__file__).resolve().parents[1] / "listener_observation.c"
        if linux:
            library = site / "privilege_observation.so"
            flags = ["-shared", "-fPIC", "-ldl"]
            preload = "LD_PRELOAD"
        else:
            library = site / "privilege_observation.dylib"
            flags = ["-dynamiclib"]
            preload = "DYLD_INSERT_LIBRARIES"
        privilege_source = Path(__file__).with_name("privilege_observation.c").resolve()
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", *flags,
                        str(source), str(privilege_source), "-o", str(library)], check=True)
        events = site / "privilege-events"
        events.touch()
        if root:
            os.chown(events, account.pw_uid, account.pw_gid)
        env = dict(os.environ, **{preload: str(library), "SILLY_LISTENER_OBSERVATIONS": str(events),
                                 "SILLY_PRIVILEGE_OBSERVATIONS": "1"})
        write_config(path, configuration(port) | {"user": account.pw_name})
        invoke(binary, site, "-t", "-c", str(path), env=env)
        assert events.read_bytes() == b"", events.read_bytes()
        invoke(binary, site, "-t", "--check-bind", "-c", str(path), env=env)
        checked = events.read_bytes()
        assert checked.count(b"u") == checked.count(b"b") == 1, checked
        mutations = (b"S", b"G", b"U", b"C", b"M", b"P", b"T")
        assert not any(token in checked for token in mutations), checked
        events.write_bytes(b"")
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", port))
            occupied.listen()
            invoke(binary, site, "-c", str(path), ok=False, contains="bind failed", env=env)
        failed_bind = events.read_bytes()
        assert b"b" in failed_bind and not any(token in failed_bind for token in mutations + (b"W",)), failed_bind
        faults = [("verify", "credential verification failed")]
        if root:
            faults.extend([("groups", "supplementary groups reduction failed"),
                           ("gid", "primary GID reduction failed"),
                           ("uid", "UID reduction failed")])
        if linux and platform.libc_ver()[0] == "glibc":
            faults.extend([("capset", "capabilities: reduction failed"),
                           ("capverify", "capabilities: verification failed")])
        for fault, message in faults:
            events.write_bytes(b"")
            fault_env = env | {"SILLY_PRIVILEGE_FAULT": fault}
            invoke(binary, site, "-c", str(path), ok=False, contains=message, env=fault_env)
            failed = events.read_bytes()
            assert b"b" in failed and b"W" not in failed, failed
            with socket.socket() as reusable:
                reusable.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                reusable.bind(("127.0.0.1", port))
        events.write_bytes(b"")
        paused = subprocess.Popen([binary, "-c", str(path)], cwd=site,
                                  env=env | {"SILLY_PRIVILEGE_PAUSE_AFTER_BIND": "1"},
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while b"B" not in events.read_bytes():
                assert paused.poll() is None, paused.communicate()
                assert time.monotonic() < deadline
                time.sleep(.01)
            stop(paused, signal.SIGTERM)
            assert b"W" not in events.read_bytes(), events.read_bytes()
            with socket.socket() as reusable:
                reusable.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                reusable.bind(("127.0.0.1", port))
        finally:
            if paused.poll() is None:
                paused.kill()
                paused.communicate()
        for policy in cases:
            events.write_bytes(b"")
            write_config(path, configuration(port) | policy)
            process = launch(binary, site, path, port, env=env)
            try:
                retained = 0
                if policy.get("capabilities"):
                    retained = 1024
                if linux:
                    print(f"privileges {policy}: verified {verify_threads(process, account, retained, root)} worker tasks")
                startup = events.read_bytes()
                expected_lookup = 0
                if root or "user" in policy:
                    expected_lookup = 1
                assert startup.count(b"u") == expected_lookup and startup.count(b"b") == 1, startup
                assert startup.count(b"I") == 2, startup
                assert startup.rindex(b"I") < startup.index(b"W"), startup
                if linux:
                    assert startup.count(b"J") == 2, startup
                    assert startup.count(b"N") == startup.count(b"K") == 2, startup
                    assert startup.count(b"C") == startup.count(b"P") == 1, startup
                    expected_retention_calls = 1
                    if root and retained:
                        expected_retention_calls = 2
                    assert startup.count(b"M") == expected_retention_calls, startup
                    assert 2 <= startup.count(b"A") <= 128, startup
                    if platform.libc_ver()[0] == "glibc":
                        assert startup.count(b"H") == 2 and startup.count(b"T") == 1, startup
                if root:
                    assert startup.index(b"b") < startup.index(b"S") < startup.index(b"G") < startup.index(b"U"), startup
                else:
                    assert not any(token in startup for token in (b"S", b"G", b"U")), startup
                persistent_requests(port)
                assert events.read_bytes() == startup, (startup, events.read_bytes())
                print(f"privilege startup observations {startup!r}, delta after 32 requests: 0")
                if linux:
                    verify_threads(process, account, retained, root)
                if root:
                    assert request(port, target="/protected.txt")[0] != 200
                stop(process, signal.SIGTERM)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
        if root:
            if linux:
                configured = pwd.getpwnam("daemon")
                assert configured.pw_uid not in (0, account.pw_uid)
                write_config(path, configuration(port) | {"user": configured.pw_name})
                process = launch(binary, site, path, port)
                try:
                    print(f"explicit {configured.pw_name}: verified {verify_threads(process, configured, 0, True)} worker tasks")
                    persistent_requests(port)
                    stop(process, signal.SIGTERM)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate()
            for name in ("server.pem", "server.key", "ca.pem"):
                fixture = site / name
                fixture.write_bytes((credentials / name).read_bytes())
                if name == "server.key":
                    fixture.chmod(0o600)
                else:
                    fixture.chmod(0o644)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=str(site / "ca.pem"))
            write_config(path, configuration(port, tls=True))
            process = launch(binary, site, path, port, context=context)
            try:
                persistent_requests(port, context)
                assert request(port, target="/protected.txt", context=context)[0] != 200
                stop(process, signal.SIGTERM)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
            for allow in (True, False):
                if allow:
                    run_dir = site / "service"
                else:
                    run_dir = site / "admin"
                run_dir.mkdir(mode=0o755)
                if allow:
                    os.chown(run_dir, account.pw_uid, account.pw_gid)
                socket_path = run_dir / "http.sock"
                config = configuration(port)
                config["listen"] = {"type": "unix", "port": str(socket_path),
                                    "owner": account.pw_name, "permission": 660}
                write_config(path, config)
                process = subprocess.Popen([binary, "-c", str(path)], cwd=site,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    deadline = time.monotonic() + 10
                    while not socket_path.exists():
                        assert process.poll() is None, process.communicate()
                        assert time.monotonic() < deadline
                        time.sleep(.03)
                    conn = http.client.HTTPConnection("localhost", timeout=3)
                    stream = socket.socket(socket.AF_UNIX)
                    stream.settimeout(3)
                    stream.connect(str(socket_path))
                    conn.sock = stream
                    try:
                        conn.request("GET", "/hello.txt")
                        response = conn.getresponse()
                        assert response.status == 200 and response.read() == b"hello\n"
                    finally:
                        conn.close()
                    expected_exit = 1
                    if allow:
                        expected_exit = 0
                    errors = termination(process, expected_exit)
                    assert socket_path.exists() != allow
                    if not allow:
                        assert b"retained Unix socket" in errors
                        socket_path.unlink()
                        events.write_bytes(b"")
                        failed = subprocess.run([binary, "-c", str(path)], cwd=site,
                                                env=env | {"SILLY_PRIVILEGE_FAULT": "verify"},
                                                capture_output=True, timeout=10)
                        assert failed.returncode != 0 and socket_path.exists(), failed
                        assert b"credential verification failed" in failed.stderr, failed
                        assert b"retained Unix socket" in failed.stderr, failed
                        assert b"W" not in events.read_bytes(), events.read_bytes()
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate()
            if linux:
                for policy in ({}, {"user": account.pw_name, "capabilities": []}):
                    config = configuration(port) | policy
                    write_config(path, config)
                    child = subprocess.Popen([binary, "-c", str(path)], cwd=site,
                                             user=account.pw_uid, group=account.pw_gid,
                                             extra_groups=[account.pw_gid],
                                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    try:
                        deadline = time.monotonic() + 10
                        while True:
                            assert child.poll() is None, child.communicate()
                            try:
                                if request(port) == (200, "6", b"hello\n"):
                                    break
                            except OSError:
                                pass
                            assert time.monotonic() < deadline
                            time.sleep(.03)
                        verify_threads(child, account, 0, False, {account.pw_gid})
                        persistent_requests(port)
                        stop(child, signal.SIGTERM)
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.communicate()
                config["capabilities"] = ["cap_net_bind_service"]
                write_config(path, config)
                denied = subprocess.run([binary, "-c", str(path)], cwd=site,
                                        user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                                        capture_output=True, timeout=10)
                assert denied.returncode != 0 and b"requested bind capability unavailable" in denied.stderr, denied
                write_config(path, configuration(port) | {"user": configured.pw_name})
                denied = subprocess.run([binary, "-c", str(path)], cwd=site,
                                        user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                                        capture_output=True, timeout=10)
                assert denied.returncode != 0 and b"does not match launcher" in denied.stderr, denied
    print("standalone process privileges: validation, identity, 32 persistent requests and cleanup passed")


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])
