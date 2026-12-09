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


def connect(port, context, session=None):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as transport:
        with context.wrap_socket(transport, server_hostname="localhost", session=session) as tls:
            tls.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response = bytearray()
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
            assert response.startswith(b"HTTP/1.1 200 ")
            assert response.endswith(b"hello\n")
            return tls.session, tls.session_reused


def test_policy(binary, directory, version, mode, cap, alpn):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    configuration = {
        "ssl-session-resumption": {"mode": mode},
        "listen": {
            "host": "127.0.0.1",
            "port": port,
            "ssl": {"certificate-file": "cert.pem", "key-file": "key.pem", "max-tickets": cap},
        },
        "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}},
    }
    path = directory / "site.yaml"
    path.write_text(json.dumps(configuration), encoding="utf-8")
    context = ssl.create_default_context(cafile=str(directory / "cert.pem"))
    context.minimum_version = version
    context.maximum_version = version
    if alpn:
        context.set_alpn_protocols(["http/1.1"])
    process = subprocess.Popen([binary, "--conf", str(path)], cwd=directory,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 10
        while True:
            assert process.poll() is None
            try:
                session, reused = connect(port, context)
                break
            except ConnectionRefusedError:
                assert time.monotonic() < deadline
                time.sleep(0.03)
        assert not reused
        if mode == "off" or (cap == 0 and version == ssl.TLSVersion.TLSv1_3):
            assert not session.has_ticket
            _, reused = connect(port, context)
            assert not reused
        else:
            assert session.has_ticket
            _, reused = connect(port, context, session)
            assert reused
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            output, errors = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            output, errors = process.communicate()
        assert process.returncode == 0, (output, errors)


def test_wire(binary, directory, client, cap, mode="ticket"):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    configuration = {
        "ssl-session-resumption": {"mode": mode},
        "listen": {
            "host": "127.0.0.1",
            "port": port,
            "ssl": {"certificate-file": "cert.pem", "key-file": "key.pem", "max-tickets": cap},
        },
        "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}},
    }
    path = directory / "wire.yaml"
    path.write_text(json.dumps(configuration), encoding="utf-8")
    process = subprocess.Popen([binary, "--conf", str(path)], cwd=directory,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 10
        readiness = ssl.create_default_context(cafile=str(directory / "cert.pem"))
        readiness.minimum_version = ssl.TLSVersion.TLSv1_3
        readiness.maximum_version = ssl.TLSVersion.TLSv1_3
        while True:
            assert process.poll() is None
            try:
                connect(port, readiness)
                break
            except ConnectionRefusedError:
                assert time.monotonic() < deadline
                time.sleep(0.03)
        for initial, resumed in [(-1, 0), (0, 0), (1, 0), (4, 1), (255, 4)]:
            full = min(cap, 2 if initial < 0 else initial) if mode == "ticket" else 0
            renewal = min(cap, 1, 1 if initial < 0 else resumed) if mode == "ticket" else 0
            command = [client, str(port), str(directory / "cert.pem"), str(initial),
                       str(resumed), str(full), str(renewal)]
            if mode == "off":
                command.append("off")
            subprocess.run(command, check=True, timeout=10)
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            output, errors = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            output, errors = process.communicate()
        assert process.returncode == 0, (output, errors)


def main():
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "public").mkdir()
        (root / "public" / "hello.txt").write_bytes(b"hello\n")
        subprocess.run([os.environ.get("OPENSSL", "openssl"), "req", "-x509", "-newkey",
                        "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-addext",
                        "subjectAltName=DNS:localhost", "-days", "1",
                        "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem")],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for mode, cap in (("off", 4), ("ticket", 0), ("ticket", 1), ("ticket", 4), ("ticket", 16)):
                for alpn in (False, True):
                    test_policy(binary, root, version, mode, cap, alpn)
                    print(f"{version.name} {mode} cap={cap} alpn={alpn}: pass")
        if len(sys.argv) == 3:
            client = str(Path(sys.argv[2]).resolve())
            for invalid in ("bad", "4extra", "256", "99999999999999999999999"):
                result = subprocess.run([client, "443", str(root / "cert.pem"), invalid,
                                         "0", "0", "0"], timeout=5)
                assert result.returncode == 2
            for cap in (0, 1, 4):
                test_wire(binary, root, client, cap)
                print(f"TLSv1_3 ticket request wire cap={cap}: pass")
            test_wire(binary, root, client, 4, "off")
            print("TLSv1_3 disabled request wire: pass")


if __name__ == "__main__":
    main()
