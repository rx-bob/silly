"""Process-local PID lease lifecycle checks."""
import json
import os
import pwd
from pathlib import Path
import resource
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import http.client


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def config(root, name, number, pid="run/worker.pid"):
    path = root / name
    path.write_text(json.dumps({
        "listen": {"host": "127.0.0.1", "port": number},
        "max-connections": 8,
        "pid-file": pid,
        "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}},
    }))
    return path


def start(binary, path, root, limit=None, env=None):
    def prepare():
        resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
    return subprocess.Popen([binary, "-c", str(path)], cwd=root,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
                            preexec_fn=prepare if limit else None)


def ready(process, number, pid):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert process.poll() is None, process.communicate(timeout=3)
        try:
            connection = http.client.HTTPConnection("127.0.0.1", number, timeout=.2)
            try:
                connection.request("GET", "/hello.txt")
                response = connection.getresponse()
                if response.status == 200 and response.read() == b"hello\n":
                    assert pid.read_bytes() == f"{process.pid}\n".encode()
                    expected_uid = pwd.getpwnam("nobody").pw_uid if os.geteuid() == 0 else os.geteuid()
                    assert pid.stat().st_uid == expected_uid
                    return
            finally:
                connection.close()
        except OSError:
            time.sleep(.03)
    raise AssertionError("worker did not become ready")


def stop(process, sig=signal.SIGTERM):
    if process.poll() is None:
        process.send_signal(sig)
    return process.wait(timeout=10)


def disposition_checks(root, library):
    fixture = root / "crash-dispositions"
    process_sources = Path(__file__).resolve().parent
    native = process_sources.parents[2] / "native"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    str(process_sources / "crash_dispositions.c"), str(native / "crash_signal.c"),
                    str(native / "crash_images.c"), "-o", str(fixture)], check=True, timeout=20)
    subprocess.run([str(fixture)], check=True, timeout=5)
    env = dict(os.environ)
    env["DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"] = str(library)
    env["SILLY_TEST_FAIL_FATAL_INSTALL"] = "1"
    subprocess.run([str(fixture), "fail"], env=env, check=True, timeout=5)


def traffic_check(binary, root, config_path, number, pid):
    library = root / ("observer.dylib" if sys.platform == "darwin" else "observer.so")
    source = Path(__file__).resolve().parent / "process_observation.c"
    flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC", "-ldl"]
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", *flags, str(source), "-o", str(library)],
                   check=True, timeout=20)
    disposition_checks(root, library)
    preload = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
    install_failure = dict(os.environ, SILLY_TEST_FAIL_FATAL_INSTALL="1")
    install_failure[preload] = str(library)
    failed = start(binary, config_path, root, env=install_failure)
    _, diagnostic = failed.communicate(timeout=10)
    assert failed.returncode != 0 and b"crash-handler" in diagnostic, diagnostic
    assert not pid.exists()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", number))
    events = root / "process-events"
    events.touch()
    if os.geteuid() == 0:
        service = pwd.getpwnam("nobody")
        os.chown(events, service.pw_uid, service.pw_gid)
    env = dict(os.environ)
    env["SILLY_PROCESS_OBSERVATIONS"] = str(events)
    env["SILLY_PROCESS_CONFIG"] = str(config_path)
    env["DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"] = str(library)
    process = start(binary, config_path, root, env=env)
    try:
        ready(process, number, pid)
        time.sleep(.1)
        startup = events.read_bytes()
        assert all(key in startup for key in (b"L", b"D", b"F", b"E", b"C", b"G")), startup
        assert b"W" not in startup, startup
        def request(connection):
            connection.request("GET", "/hello.txt")
            response = connection.getresponse()
            assert response.status == 200 and response.read() == b"hello\n"
        connection = http.client.HTTPConnection("127.0.0.1", number, timeout=2)
        try:
            for _ in range(32):
                request(connection)
            assert connection.sock is not None
        finally:
            connection.close()
        for _ in range(32):
            connection = http.client.HTTPConnection("127.0.0.1", number, timeout=2)
            try:
                request(connection)
            finally:
                connection.close()
        assert events.read_bytes() == startup, (startup, events.read_bytes())
        assert stop(process) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def pending_stop_check(binary, root, config_path, pid):
    library = root / ("listener.dylib" if sys.platform == "darwin" else "listener.so")
    source = Path(__file__).resolve().parents[1] / "listener_observation.c"
    flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC", "-ldl"]
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", *flags, str(source), "-o", str(library)],
                   check=True, timeout=20)
    events = root / "pending-events"
    env = dict(os.environ)
    env["SILLY_LISTENER_OBSERVATIONS"] = str(events)
    env["SILLY_PRIVILEGE_PAUSE_AFTER_BIND"] = "1"
    env["DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"] = str(library)
    process = start(binary, config_path, root, env=env)
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            assert process.poll() is None
            if events.exists() and b"B" in events.read_bytes():
                break
            time.sleep(.02)
        else:
            raise AssertionError("bind pause was not observed")
        assert stop(process) == 0
        assert not pid.exists()
        assert not list(pid.parent.iterdir())
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def exact_target(binary, root, config_path):
    # Linux launchers/emulators may retain additional descriptors above the
    # three standard streams. Discover the production minimum, not an assumed
    # vacant table, with a child-only check-bind and no PID publication.
    limit = 39
    for _ in range(8):
        result = subprocess.run([binary, "-t", "--check-bind", "-c", str(config_path)], cwd=root,
                                capture_output=True, timeout=10,
                                preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit)))
        if result.returncode == 0:
            return limit
        match = re.search(rb"required/minimum target (\d+)", result.stderr)
        assert match and b"insufficient hard limit" in result.stderr, result.stderr
        required = int(match.group(1))
        assert limit < required <= 128, (limit, required)
        limit = required
    raise AssertionError("descriptor minimum did not stabilize")


def run(binary):
    with tempfile.TemporaryDirectory(prefix="silly-pid-", dir="/tmp") as temp:
        root = Path(temp)
        (root / "public").mkdir()
        (root / "public/hello.txt").write_text("hello\n")
        (root / "run").mkdir()
        root.chmod(0o755)
        if os.geteuid() == 0:
            service = pwd.getpwnam("nobody")
            os.chown(root / "run", service.pw_uid, service.pw_gid)
        pid = root / "run/worker.pid"
        number, second = port(), port()
        first_config = config(root, "first.conf", number)
        second_config = config(root, "second.conf", second)
        for flags in (["-t"], ["-t", "--check-bind"]):
            result = subprocess.run([binary, *flags, "-c", str(first_config)], cwd=root,
                                    capture_output=True, timeout=10)
            assert result.returncode == 0, result.stderr
            assert not list(pid.parent.iterdir())
        target = exact_target(binary, root, first_config)
        assert target >= 40
        children = []
        try:
            low = start(binary, first_config, root, limit=target - 1)
            children.append(low)
            assert low.wait(timeout=10) != 0
            assert not pid.exists()
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", number))
            owner = start(binary, first_config, root)
            children.append(owner)
            ready(owner, number, pid)
            contender = start(binary, second_config, root)
            children.append(contender)
            assert contender.wait(timeout=10) != 0
            assert pid.read_bytes() == f"{owner.pid}\n".encode()
            assert stop(owner, signal.SIGINT) == 0
            assert not pid.exists()
            owner = start(binary, first_config, root)
            children.append(owner)
            ready(owner, number, pid)
            assert stop(owner, signal.SIGKILL) == -signal.SIGKILL
            assert pid.read_bytes() == f"{owner.pid}\n".encode()
            recovery = start(binary, second_config, root, limit=target)
            children.append(recovery)
            ready(recovery, second, pid)
            displaced = pid.with_name("displaced")
            pid.rename(displaced)
            pid.write_text("operator-owned\n")
            assert stop(recovery) == 0
            assert pid.read_text() == "operator-owned\n"
            assert displaced.read_bytes() == f"{recovery.pid}\n".encode()
            rejected = start(binary, first_config, root)
            children.append(rejected)
            assert rejected.wait(timeout=10) != 0
            assert pid.read_text() == "operator-owned\n"
            pid.unlink()
            sentinel = root / "sentinel"
            sentinel.write_text("untouched\n")
            for kind in ("symlink", "fifo", "hardlink"):
                if kind == "symlink":
                    pid.symlink_to(sentinel)
                elif kind == "fifo":
                    os.mkfifo(pid)
                else:
                    os.link(sentinel, pid)
                rejected = start(binary, first_config, root)
                children.append(rejected)
                assert rejected.wait(timeout=10) != 0
                assert sentinel.read_text() == "untouched\n"
                pid.unlink()
            owner = start(binary, first_config, root)
            children.append(owner)
            ready(owner, number, pid)
            pid.write_text("changed\n")
            assert stop(owner) == 0
            assert pid.read_text() == "changed\n"
            pid.unlink()
            failed = subprocess.run([binary, "-c", str(config(root, "unwritable.conf", number,
                                                              "missing/worker.pid"))],
                                    cwd=root, capture_output=True, timeout=10)
            assert failed.returncode != 0 and b"unwritable.conf" in failed.stderr and b"pid-file" in failed.stderr
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", number))
            unix_config = root / "unix-rollback.conf"
            settings = json.loads(first_config.read_text())
            settings["listen"] = {"type": "unix", "port": "run/http.sock"}
            settings["pid-file"] = "missing/worker.pid"
            unix_config.write_text(json.dumps(settings))
            rejected = start(binary, unix_config, root)
            children.append(rejected)
            assert rejected.wait(timeout=10) != 0
            assert not (root / "run/http.sock").exists()
            # The displaced generation belongs to the operator; remove this
            # fixture's sentinel before checking the otherwise empty directory.
            displaced.unlink()
            pending_stop_check(binary, root, first_config, pid)
            left = start(binary, first_config, root)
            right = start(binary, second_config, root)
            children.extend((left, right))
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and left.poll() is None and right.poll() is None:
                if pid.exists():
                    assert pid.read_bytes() in (f"{left.pid}\n".encode(), f"{right.pid}\n".encode())
                time.sleep(.01)
            assert (left.poll() is None) != (right.poll() is None)
            winner, winner_port = (left, number) if left.poll() is None else (right, second)
            ready(winner, winner_port, pid)
            assert stop(winner) == 0 and not pid.exists()
            traffic_check(binary, root, first_config, number, pid)
        finally:
            for process in children:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
    print(f"PID lease lifecycle passed (observed exact descriptor target {target})")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))
