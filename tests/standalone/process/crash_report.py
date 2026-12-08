import os
import fcntl
import json
import pwd
import shutil
from pathlib import Path
import http.client
import resource
import signal
import socket
import subprocess
import sys
import tempfile
import time


def reserve_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_ready(process, port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(process.communicate())
        try:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=.2)
            connection.request("GET", "/hello.txt", headers={"Host": "localhost"})
            response = connection.getresponse()
            response.read()
            connection.close()
            if response.status == 200:
                return
        except (OSError, http.client.HTTPException):
            time.sleep(.02)
    raise AssertionError("worker did not bind before timeout")


def no_core_files():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def wait_barrier(binary, workspace, root, site, wait_for_close):
    received = root / ("wait-on-received" if wait_for_close else "wait-off-received")
    helper_pid = root / ("wait-on-pid" if wait_for_close else "wait-off-pid")
    finished = root / ("wait-on-finished" if wait_for_close else "wait-off-finished")
    close_gate = root / ("wait-on-close" if wait_for_close else "wait-off-close")
    closed = root / ("wait-on-closed" if wait_for_close else "wait-off-closed")
    exit_gate = root / ("wait-on-exit" if wait_for_close else "wait-off-exit")
    helper = root / ("wait-on.py" if wait_for_close else "wait-off.py")
    helper.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, sys, time\n"
        "pathlib.Path(os.environ['SILLY_CRASH_HELPER_PID']).write_text(str(os.getpid()) + '\\n')\n"
        "pathlib.Path(os.environ['SILLY_CRASH_RECEIVED']).write_bytes(sys.stdin.buffer.read())\n"
        "while not pathlib.Path(os.environ['SILLY_CRASH_CLOSE_GATE']).exists(): time.sleep(.01)\n"
        "os.close(0)\n"
        "pathlib.Path(os.environ['SILLY_CRASH_CLOSED']).touch()\n"
        "while not pathlib.Path(os.environ['SILLY_CRASH_EXIT_GATE']).exists(): time.sleep(.01)\n"
        "pathlib.Path(os.environ['SILLY_CRASH_FINISHED']).touch()\n",
        encoding="utf-8")
    helper.chmod(0o755)
    port = reserve_port()
    config = root / ("wait-on.conf" if wait_for_close else "wait-off.conf")
    wait_directive = "crash-handler.wait-pipe-close: ON\n" if wait_for_close else ""
    config.write_text(
        f"listen: {{host: 127.0.0.1, port: {port}}}\n"
        f"crash-handler: {helper}\n"
        f"{wait_directive}"
        "hosts: {localhost: {paths: {/: {file.dir: site}}}}\n",
        encoding="utf-8")
    env = dict(os.environ,
               SILLY_CRASH_HELPER_PID=str(helper_pid),
               SILLY_CRASH_RECEIVED=str(received),
               SILLY_CRASH_CLOSE_GATE=str(close_gate),
               SILLY_CRASH_CLOSED=str(closed),
               SILLY_CRASH_EXIT_GATE=str(exit_gate),
               SILLY_CRASH_FINISHED=str(finished))
    log_path = root / ("wait-on.log" if wait_for_close else "wait-off.log")
    log_file = open(log_path, "wb")
    process = subprocess.Popen([binary, "-c", str(config)], cwd=workspace,
                               stdout=subprocess.DEVNULL, stderr=log_file, env=env,
                               preexec_fn=no_core_files)
    try:
        wait_ready(process, port)
        process.send_signal(signal.SIGABRT)
        record = await_contents(received, lambda data: data.endswith(b"end crash report\n"))
        assert f"fatal signal {int(signal.SIGABRT)} pid {process.pid}\n".encode() in record
        assert b"frame 0: 0x" in record, record
        child = await_pid(helper_pid)
        if wait_for_close:
            time.sleep(.1)
            assert process.poll() is None, "wait ON did not wait for helper stdin close"
        else:
            assert process.wait(timeout=5) == -signal.SIGABRT
            os.kill(child, 0)
        close_gate.touch()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not closed.exists():
            time.sleep(.01)
        assert closed.exists(), "helper did not close stdin while remaining alive"
        if wait_for_close:
            assert process.wait(timeout=5) == -signal.SIGABRT
        os.kill(child, 0)
        exit_gate.touch()
        process.communicate(timeout=5)
        await_file(finished, 5)
    finally:
        close_gate.touch()
        exit_gate.touch()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        log_file.close()


def await_file(path, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not path.exists():
        time.sleep(.01)
    assert path.exists(), f"helper did not create {path}"


def await_contents(path, valid, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists():
            data = path.read_bytes()
            if valid(data):
                return data
        time.sleep(.01)
    raise AssertionError(f"helper did not finish writing {path}")


def await_pid(path):
    data = await_contents(path, lambda value: value.endswith(b"\n") and value[:-1].isdigit())
    pid = int(data)
    assert pid > 1
    return pid


def service_identity(root):
    root.chmod(0o755)
    if os.geteuid() == 0:
        account = pwd.getpwnam("nobody")
        os.chown(root, account.pw_uid, account.pw_gid)
        return account.pw_uid, account.pw_gid
    return os.geteuid(), os.getegid()


def custom_handler_checks(binary, root, expected_identity):
    capture = root / "helper-input"
    descriptors = root / "helper-fds"
    custom = root / "handler with spaces ; literal.py"
    custom.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, sys, json\n"
        "def opened(fd):\n"
        "    try: os.fstat(fd); return True\n"
        "    except OSError: return False\n"
        "pathlib.Path(os.environ['SILLY_CRASH_CAPTURE']).write_bytes(sys.stdin.buffer.read())\n"
        "result = {'fds': [fd for fd in range(3, 64) if opened(fd)], "
        "'high': opened(int(os.environ['SILLY_CRASH_HIGH'])), "
        "'uid': os.geteuid(), 'gid': os.getegid()}\n"
        "pathlib.Path(os.environ['SILLY_CRASH_FDS']).write_text(json.dumps(result))\n"
        "print('custom diagnostics')\n",
        encoding="utf-8")
    custom.chmod(0o755)
    port = reserve_port()
    config = root / "silly.conf"
    run_dir = root / "run"
    run_dir.mkdir()
    if os.geteuid() == 0:
        os.chown(run_dir, *expected_identity)
    config.write_text(
        f"listen: {{host: 127.0.0.1, port: {port}}}\n"
        "pid-file: run/worker.pid\n"
        f"crash-handler: '{custom}'\n"
        "hosts: {localhost: {paths: {/: {file.dir: site}}}}\n",
        encoding="utf-8")
    low = os.open(os.devnull, os.O_RDONLY)
    high = fcntl.fcntl(low, fcntl.F_DUPFD, 200)
    os.close(low)
    env = dict(os.environ, SILLY_CRASH_CAPTURE=str(capture), SILLY_CRASH_FDS=str(descriptors),
               SILLY_CRASH_HIGH=str(high))
    # Emulators may add process-private descriptors independently of the worker.
    baseline = subprocess.run([str(custom)], cwd=root, env=env, input=b"", capture_output=True, timeout=5)
    assert baseline.returncode == 0, baseline
    baseline_fds = json.loads(descriptors.read_text())["fds"]
    capture.unlink()
    descriptors.unlink()

    def child_limits():
        no_core_files()
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))

    process = subprocess.Popen([binary, "-c", str(config)], cwd=root,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                               preexec_fn=child_limits, pass_fds=(high,))
    try:
        wait_ready(process, port)
        assert (run_dir / "worker.pid").read_text() == f"{process.pid}\n"
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0, (process.returncode, stdout, stderr)
        assert b"fatal signal" not in stderr, stderr
        assert b"custom diagnostics" in stderr and b"custom diagnostics" not in stdout
        await_file(capture)
        assert capture.read_bytes() == b""
        await_file(descriptors)
        observed = json.loads(descriptors.read_text())
        assert observed["fds"] == baseline_fds, (baseline_fds, observed)
        assert not observed["high"], observed
        assert (observed["uid"], observed["gid"]) == expected_identity, observed
        assert not (run_dir / "worker.pid").exists()
        os.fstat(high)
    finally:
        os.close(high)
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)


def fatal_fallback_check(binary, root, name, helper=None, env=None, marker=None):
    port = reserve_port()
    config = root / f"{name}.conf"
    directive = f"crash-handler: '{helper}'\n" if helper else ""
    config.write_text(
        f"listen: {{host: 127.0.0.1, port: {port}}}\n"
        f"{directive}"
        "hosts: {localhost: {paths: {/: {file.dir: site}}}}\n",
        encoding="utf-8")
    process = subprocess.Popen([binary, "-c", str(config)], cwd=root, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=no_core_files)
    try:
        wait_ready(process, port)
        if marker:
            await_file(marker)
            time.sleep(.05)
        process.send_signal(signal.SIGABRT)
        _, stderr = process.communicate(timeout=10)
        assert process.returncode == -signal.SIGABRT, (process.returncode, stderr)
        assert b"fatal signal" in stderr and b"frame 0: 0x" in stderr, stderr
        assert b"end crash report" in stderr, stderr
        return stderr
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)


def fallback_checks(binary, root):
    missing = fatal_fallback_check(binary, root, "missing-helper", helper=root / "never installed")
    assert missing.count(b"helper startup failed") == 1, missing
    marker = root / "exiting-helper-ready"
    helper = root / "exiting-helper.py"
    helper.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib\n"
        "os.close(0)\n"
        "pathlib.Path(os.environ['SILLY_EXIT_MARKER']).touch()\n")
    helper.chmod(0o755)
    exiting = fatal_fallback_check(binary, root, "exiting-helper", helper=helper, marker=marker,
                                   env=dict(os.environ, SILLY_EXIT_MARKER=str(marker)))
    assert b"helper delivery incomplete" in exiting, exiting

    relocated = root / "relocated silly-server"
    shutil.copy2(binary, relocated)
    empty_tools = root / "empty-tools"
    empty_tools.mkdir()
    raw = fatal_fallback_check(str(relocated), root, "relocated-no-tools",
                               env=dict(os.environ, PATH=str(empty_tools)))
    assert b"helper startup failed" not in raw, raw


def stuck_helper_check(binary, root):
    helper_pid = root / "stuck-pid"
    helper = root / "stuck-helper.py"
    helper.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "pathlib.Path(os.environ['SILLY_STUCK_PID']).write_text(str(os.getpid()) + '\\n')\n"
        "while True: time.sleep(.1)\n")
    helper.chmod(0o755)
    port = reserve_port()
    config = root / "stuck.conf"
    config.write_text(
        f"listen: {{host: 127.0.0.1, port: {port}}}\n"
        f"crash-handler: {helper}\n"
        "hosts: {localhost: {paths: {/: {file.dir: site}}}}\n")
    env = dict(os.environ, SILLY_STUCK_PID=str(helper_pid))
    process = subprocess.Popen([binary, "-c", str(config)], cwd=root, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=no_core_files)
    child = None
    try:
        wait_ready(process, port)
        child = await_pid(helper_pid)
        start = time.monotonic()
        process.send_signal(signal.SIGTERM)
        _, stderr = process.communicate(timeout=6)
        assert process.returncode == 0 and time.monotonic() - start < 5, stderr
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            child = None
        else:
            raise AssertionError("stuck helper was not reaped")
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if child:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.communicate(timeout=5)


def run(binary, workspace):
    binary = str(Path(binary).resolve())
    workspace = Path(workspace).resolve()
    sample = b"fatal signal 11\nframe 0: 0x1234\ntrace truncated or unavailable\nend crash report\n"
    helper = subprocess.run([binary, "--internal-crash-reporter"], input=sample,
                            capture_output=True, timeout=5)
    assert helper.returncode == 0, helper
    assert helper.stderr == sample, helper.stderr
    partial = subprocess.run([binary, "--internal-crash-reporter"], input=b"frame 0: 0x1234\n",
                             capture_output=True, timeout=5)
    assert partial.returncode != 0 and b"frame 0: 0x1234" in partial.stderr
    assert b"incomplete record" in partial.stderr

    with tempfile.TemporaryDirectory(prefix="silly-crash-report-") as temporary:
        root = Path(temporary)
        expected_identity = service_identity(root)
        frames = root / "crash-frames"
        subprocess.run([
            "cc", "-std=c11", "-O0", "-g", "-fno-omit-frame-pointer",
            "-fno-optimize-sibling-calls", "-Wall", "-Wextra", "-Wpedantic",
            "-Wstrict-prototypes", "-Wshadow",
            str(workspace / "tests/standalone/process/crash_frames.c"),
            str(workspace / "native/crash_signal.c"),
            str(workspace / "native/crash_channel.c"),
            str(workspace / "native/crash_images.c"), "-o", str(frames),
        ], check=True, cwd=workspace, timeout=30)
        trace = subprocess.run([str(frames), binary], capture_output=True,
                              preexec_fn=no_core_files, timeout=10)
        assert trace.returncode == -signal.SIGABRT, trace
        assert trace.stderr.count(b"frame ") >= 3, trace.stderr
        middle = trace.stderr.find(b"crash_frame_middle")
        top = trace.stderr.find(b"crash_frame_top")
        assert 0 <= middle < top, trace.stderr

        site = root / "site"
        site.mkdir()
        (site / "hello.txt").write_text("hello\n", encoding="utf-8")
        custom_handler_checks(binary, root, expected_identity)
        fallback_checks(binary, root)
        stuck_helper_check(binary, root)

        for fatal in (signal.SIGABRT, signal.SIGBUS, signal.SIGFPE, signal.SIGILL, signal.SIGSEGV):
            default_config = root / f"default-{fatal}.conf"
            port = reserve_port()
            default_config.write_text(
                f"listen: {{host: 127.0.0.1, port: {port}}}\n"
                "hosts: {localhost: {paths: {/: {file.dir: site}}}}\n",
                encoding="utf-8")
            crashed = subprocess.Popen([binary, "-c", str(default_config)], cwd=workspace,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       preexec_fn=no_core_files)
            try:
                wait_ready(crashed, port)
                crashed.send_signal(fatal)
                stdout, stderr = crashed.communicate(timeout=10)
                assert crashed.returncode == -fatal, (fatal, crashed.returncode, stdout, stderr)
                assert f"fatal signal {int(fatal)} pid {crashed.pid}\n".encode() in stderr, (fatal, stderr)
                assert b"frame 0: 0x" in stderr and b"end crash report" in stderr, (fatal, stderr)
            finally:
                if crashed.poll() is None:
                    crashed.kill()
                    crashed.communicate()

        wait_barrier(binary, workspace, root, site, False)
        wait_barrier(binary, workspace, root, site, True)
    print("crash reporter: named frames, five fatal statuses, wait barriers, high-FD isolation, fallback and teardown passed")


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])
