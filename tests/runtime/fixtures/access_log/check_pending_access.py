import json
import os
import pathlib
import select
import socket
import subprocess
import sys
import tempfile
import time



def output_line(server, stdout_buffer, timeout=15):
    deadline = time.monotonic() + timeout
    while b"\n" not in stdout_buffer:
        remaining = deadline - time.monotonic()
        assert remaining > 0, "fixture stdout timed out"
        assert select.select([server.stdout], [], [], remaining)[0], "fixture stdout timed out"
        chunk = os.read(server.stdout.fileno(), 4096)
        assert chunk, "fixture exited before expected output"
        stdout_buffer.extend(chunk)
        assert len(stdout_buffer) <= 65536, "unbounded fixture output"
    end = stdout_buffer.index(b"\n")
    line = bytes(stdout_buffer[:end])
    del stdout_buffer[:end + 1]
    return line.decode().strip()


def request(port, method="GET", body=None):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.settimeout(10)
        if body is None:
            wire = f"{method} / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
        else:
            wire = (f"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n"
                    f"Connection: close\r\n\r\n".encode() + body)
        sock.sendall(wire)
        if body is not None:
            sock.shutdown(socket.SHUT_WR)
        response = bytearray()
        while chunk := sock.recv(4096):
            response.extend(chunk)
            assert len(response) <= 65536, "unbounded fixture response"
        return bytes(response)


def wait_for(predicate, message, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError(message)


def read_pid(path):
    return int(path.read_text().splitlines()[0])


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def wait_dead(pid):
    wait_for(lambda: not alive(pid), f"owned pipe child {pid} did not exit")


def exercise_directory(directory, port, expected_access):
    access_pid_file = directory / "access.pid"
    error_pid_file = directory / "error.pid"
    access_log = directory / "access.log"
    error_log = directory / "error.log"

    response = request(port)
    assert response.startswith(b"HTTP/1.1 200"), response
    assert response.endswith(b"ok"), response
    if expected_access == 2:
        response = request(port, "POST", b"x")
        assert response.startswith(b"HTTP/1.1 400"), response

    access_pid = wait_for(lambda: read_pid(access_pid_file) if access_pid_file.exists() else None,
                          "raw access pipe did not start")
    error_pid = wait_for(lambda: read_pid(error_pid_file) if error_pid_file.exists() else None,
                         "ErrorLog.Pipe child did not start")
    assert access_pid != error_pid, (access_pid, error_pid)
    expected_lines = [b"GET 200 2"]
    if expected_access == 2:
        expected_lines.append(b"POST 400 0")
    wait_for(
        lambda: sorted(access_log.read_bytes().splitlines()) == sorted(expected_lines)
        if access_log.exists() else False,
        "raw access records missing or incomplete",
    )
    if expected_access == 2:
        def has_request_error():
            if not error_log.exists():
                return False
            try:
                rows = [json.loads(row) for row in error_log.read_text().splitlines()]
            except json.JSONDecodeError:
                return False
            return any(row.get("phase") == "request" and row.get("reason") == "body_truncated"
                       for row in rows)

        wait_for(has_request_error, "ErrorLog.Pipe did not receive request failure")
    return access_pid, error_pid


def check(binary):
    stdout_buffer = bytearray()
    with tempfile.TemporaryDirectory(prefix="silly-pending-access-") as temporary:
        root = pathlib.Path(temporary)
        first_dir = root / "first"
        second_dir = root / "second"
        first_dir.mkdir()
        second_dir.mkdir()
        with subprocess.Popen([binary, str(root)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as server:
            try:
                label, port = output_line(server, stdout_buffer).split()
                assert label == "first"
                first_pids = exercise_directory(first_dir, int(port), 2)

                server.stdin.write(b"a")
                server.stdin.flush()
                assert output_line(server, stdout_buffer) == "pending"
                assert all(alive(pid) for pid in first_pids), first_pids
                assert sorted((first_dir / "access.log").read_bytes().splitlines()) == [
                    b"GET 200 2", b"POST 400 0"
                ]

                server.stdin.write(b"b")
                server.stdin.flush()
                assert output_line(server, stdout_buffer) == "resumed"
                for pid in first_pids:
                    wait_dead(pid)

                label, port = output_line(server, stdout_buffer).split()
                assert label == "second"
                second_pids = exercise_directory(second_dir, int(port), 1)
                assert not set(first_pids) & set(second_pids), (first_pids, second_pids)

                server.stdin.write(b"c")
                server.stdin.flush()
                assert output_line(server, stdout_buffer) == "done"
                assert server.wait(timeout=15) == 0
                for pid in second_pids:
                    wait_dead(pid)
                assert (second_dir / "access.log").read_bytes().splitlines() == [b"GET 200 2"]
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
    check_pipe_failure(binary, "broken", 8)
    check_pipe_failure(binary, "stalled", 400)


def check_pipe_failure(binary, mode, failures):
    stdout_buffer = bytearray()
    with tempfile.TemporaryDirectory(prefix=f"silly-error-pipe-{mode}-") as temporary:
        root = pathlib.Path(temporary)
        directory = root / mode
        directory.mkdir()
        error_pid_file = directory / "error.pid"
        access_pid_file = directory / "access.pid"
        raw_log = directory / "access.log"
        known_pids = []
        with subprocess.Popen(
            [binary, str(root), mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as server:
            try:
                label, port = output_line(server, stdout_buffer).split()
                assert label == mode
                error_pid = wait_for(
                    lambda: read_pid(error_pid_file) if error_pid_file.exists() else None,
                    f"{mode} ErrorLog.Pipe child did not start",
                )
                access_pid = wait_for(
                    lambda: read_pid(access_pid_file) if access_pid_file.exists() else None,
                    f"{mode} raw access pipe did not start",
                )
                known_pids.extend([error_pid, access_pid])
                assert error_pid != access_pid
                if mode == "stalled":
                    assert alive(error_pid), "stalled error consumer exited early"

                for _ in range(failures):
                    response = request(int(port), "POST", b"x")
                    assert response.startswith(b"HTTP/1.1 400"), response[:200]

                response = request(int(port))
                assert response.startswith(b"HTTP/1.1 200") and response.endswith(b"ok"), response
                wait_for(
                    lambda: raw_log.exists() and b"GET 200 2" in raw_log.read_bytes().splitlines(),
                    f"{mode} ErrorLog.Pipe failure stranded healthy raw access logging",
                )
                if mode == "stalled":
                    assert alive(error_pid), "non-reading child should remain alive until shutdown"

                server.stdin.write(b"s")
                server.stdin.flush()
                assert output_line(server, stdout_buffer) == "done"
                assert server.wait(timeout=10) == 0, f"{mode} server did not stop boundedly"
                for pid in known_pids:
                    wait_dead(pid)
                assert b"GET 200 2" in raw_log.read_bytes().splitlines()
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
                for pid in known_pids:
                    if alive(pid):
                        try:
                            os.kill(pid, 9)
                        except ProcessLookupError:
                            pass


if __name__ == "__main__":
    check(sys.argv[1])
    print("pending shutdown, restart, and failed error-pipe fixture passed")
