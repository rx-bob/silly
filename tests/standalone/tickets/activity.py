import http.client
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def request(connection, target):
    connection.request("GET", target)
    response = connection.getresponse()
    body = response.read()
    assert response.status == 200
    return body


def metrics(connection):
    result = tuple(int(count) for count in request(connection, "/metrics").split())
    assert len(result) == 8
    return result


def test_mode(binary, root, mode):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    process = subprocess.Popen([binary, str(root / "cert.pem"), str(root / "key.pem"),
                                str(port), mode, str(root / "tickets.yaml")],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.create_default_context(cafile=str(root / "cert.pem"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    def open_connection():
        if mode == "plain":
            return http.client.HTTPConnection("localhost", port, timeout=5)
        return http.client.HTTPSConnection("localhost", port, context=context, timeout=5)

    connection = open_connection()
    try:
        deadline = time.monotonic() + 10
        while True:
            assert process.poll() is None
            try:
                before = metrics(connection)
                break
            except ConnectionRefusedError:
                connection.close()
                connection = open_connection()
                assert time.monotonic() < deadline
                time.sleep(0.03)
        transport = connection.sock
        assert transport is not None
        if mode != "plain":
            assert not transport.session_reused
        for _ in range(32):
            assert request(connection, "/hello") == b"hello"
            assert connection.sock is transport
        assert metrics(connection) == before
        connection.close()
        previous = before
        for _ in range(32):
            fresh = open_connection()
            try:
                current = metrics(fresh)
                assert fresh.sock is not None
                if mode != "plain":
                    assert not fresh.sock.session_reused
            finally:
                fresh.close()
            if mode in ("off", "plain"):
                assert current == (0,) * 8
            else:
                changes = [new - old for new, old in zip(current, previous)]
                assert changes[:4] == [0, 1, 1, 1], changes
                assert 1 <= changes[4] <= 8, changes
                assert changes[5:] == [0, 1, 0], changes
            previous = current
        if mode in ("internal", "rotation"):
            assert before[0] == 1 and before[5] == before[7] == 2
        elif mode == "file":
            assert before[0] == 1 and before[5] == before[7] == 0
        else:
            assert before == (0,) * 8
        print(f"{mode}: 32 persistent + 32 fresh verified requests, actual ticket activity {previous}")
        if mode == "rotation":
            time.sleep(1.2)
            fresh = open_connection()
            try:
                due = metrics(fresh)
            finally:
                fresh.close()
            generated = due[5] - previous[5]
            assert 1 <= generated <= 2 and due[7] - previous[7] == generated
            print(f"due rollover: {generated} epoch publication(s), {due[6] - previous[6]} per-ticket IV")
    finally:
        connection.close()
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_failure(binary, root, mode, version):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    process = subprocess.Popen([binary, str(root / "cert.pem"), str(root / "key.pem"),
                                str(port), mode, str(root / "tickets.yaml")],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.create_default_context(cafile=str(root / "cert.pem"))
    context.minimum_version = version
    context.maximum_version = version
    connection = http.client.HTTPSConnection("localhost", port, context=context, timeout=5)
    try:
        deadline = time.monotonic() + 10
        while True:
            assert process.poll() is None
            try:
                assert request(connection, "/hello") == b"hello"
                break
            except ConnectionRefusedError:
                connection.close()
                connection = http.client.HTTPSConnection("localhost", port, context=context, timeout=5)
                assert time.monotonic() < deadline
                time.sleep(0.03)
        assert connection.sock is not None
        assert not connection.sock.session_reused
        assert not connection.sock.session.has_ticket
        assert request(connection, "/hello") == b"hello"
        print(f"{mode} {version.name}: fresh verified handshake, no ticket")
    finally:
        connection.close()
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def main():
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run([os.environ.get("OPENSSL", "openssl"), "req", "-x509", "-newkey",
                        "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-addext",
                        "subjectAltName=DNS:localhost", "-days", "1", "-keyout", str(root / "key.pem"),
                        "-out", str(root / "cert.pem")], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        now = int(time.time() * 1000)
        fd = os.open(root / "tickets.yaml", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(f"- name: {os.urandom(16).hex()}\n"
                         f"  cipher: aes-256-cbc\n  hash: sha256\n"
                         f"  key: {os.urandom(96).hex()}\n"
                         f"  not_before: {now - 1000}\n  not_after: {now + 60000}\n")
        for mode in ("plain", "off", "internal", "file", "rotation"):
            test_mode(binary, root, mode)
        for mode in ("scope-failure", "clock-failure", "clock-generation-failure"):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                test_failure(binary, root, mode, version)


if __name__ == "__main__":
    main()
