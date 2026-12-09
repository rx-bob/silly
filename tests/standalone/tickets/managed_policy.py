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

from file_preflight import entry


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
            _, body = response.split(b"\r\n\r\n", 1)
            return tls.session, tls.session_reused, bytes(body)


def wait_until(check, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except OSError:
            pass
        time.sleep(0.03)
    raise AssertionError("deadline expired")


def atomic_file(path, contents):
    staged = path.with_name("ticket-next.yaml")
    staged.write_text(contents, encoding="ascii")
    staged.chmod(0o600)
    staged.replace(path)


def generate_site(root):
    for name in ("old", "new"):
        (root / name).mkdir()
        (root / name / "hello.txt").write_text(name + "\n", encoding="ascii")
    subprocess.run([os.environ.get("OPENSSL", "openssl"), "req", "-x509", "-newkey",
                    "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-addext",
                    "subjectAltName=DNS:localhost", "-days", "1", "-keyout",
                    str(root / "key.pem"), "-out", str(root / "cert.pem")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def configuration(port, store):
    policy = {"mode": "ticket", "lifetime": 8, "ticket-store": store}
    if store == "file":
        policy["ticket-file"] = "ticket.yaml"
    return {
        "ssl-session-resumption": policy,
        "pid-file": "server.pid",
        "error-log": "server.log",
        "listen": {
            "host": "127.0.0.1",
            "port": port,
            "ssl": {"certificate-file": "cert.pem", "key-file": "key.pem", "max-tickets": 1},
        },
        "hosts": {"localhost": {"paths": {"/": {"file.dir": "old"}}}},
    }


def start(binary, root, mode):
    args = [binary, "-m", mode, "-c", "site.yaml"]
    if mode == "daemon":
        result = subprocess.run(args, cwd=root, capture_output=True, timeout=25)
        assert result.returncode == 0, result.stderr
        return None
    return subprocess.Popen(args, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop(process, pid, pidfile):
    if pid is not None and pidfile.exists():
        os.kill(pid, signal.SIGTERM)
        wait_until(lambda: not pidfile.exists(), 40)
    if process is not None:
        if process.poll() is None and pid is None:
            process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_managed(binary, root, mode, version, store):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = configuration(port, store)
    path = root / "site.yaml"
    path.write_text(json.dumps(config), encoding="ascii")
    ticket_file = root / "ticket.yaml"
    if store == "file":
        now = time.time_ns() // 1000000
        first = entry(now, start=now - 1000, finish=now + 120000)
        atomic_file(ticket_file, first)
    if store == "file":
        atomic_file(ticket_file, "redacted-invalid-fixture\n")
        invalid = subprocess.run([binary, "-t", "-c", "site.yaml"], cwd=root,
                                 capture_output=True, timeout=10)
        assert invalid.returncode != 0
        assert b"ticket-file" in invalid.stderr
        assert b"redacted-invalid-fixture" not in invalid.stderr
        atomic_file(ticket_file, first)
        valid = subprocess.run([binary, "-t", "-c", "site.yaml"], cwd=root,
                               capture_output=True, timeout=10)
        assert valid.returncode == 0
        assert not (root / "server.pid").exists()
    context = ssl.create_default_context(cafile=str(root / "cert.pem"))
    context.minimum_version = version
    context.maximum_version = version
    pidfile = root / "server.pid"
    process = start(binary, root, mode)
    pid = None
    try:
        pid = int(wait_until(lambda: pidfile.read_text() if pidfile.exists() else None))
        wait_until(lambda: connect(port, context)[2] == b"old\n")
        overlap, reused, _ = connect(port, context)
        assert overlap.has_ticket and not reused
        expiry, reused, _ = connect(port, context)
        assert expiry.has_ticket and not reused
        rejection, reused, _ = connect(port, context)
        assert rejection.has_ticket and not reused
        config["ssl-session-resumption"]["lifetime"] = 9
        config["hosts"]["localhost"]["paths"]["/"]["file.dir"] = "missing"
        path.write_text(json.dumps(config), encoding="ascii")
        os.kill(pid, signal.SIGHUP)
        log = root / "server.log"
        wait_until(lambda: log.exists() and "candidate preparation or handoff failed" in log.read_text())
        _, reused, body = connect(port, context, rejection)
        assert reused and body == b"old\n"
        config["ssl-session-resumption"]["lifetime"] = 8
        config["hosts"]["localhost"]["paths"]["/"]["file.dir"] = "new"
        path.write_text(json.dumps(config), encoding="ascii")
        os.kill(pid, signal.SIGHUP)
        wait_until(lambda: connect(port, context)[2] == b"new\n")
        _, reused, body = connect(port, context, overlap)
        assert reused and body == b"new\n"
        if store == "file":
            second = entry(now, start=now, finish=now + 120000)
            atomic_file(ticket_file, first + second)
            time.sleep(1.3)
            assert connect(port, context, expiry)[1]
            revoke, _, _ = connect(port, context)
            third = entry(now, start=now + 1, finish=now + 120000)
            atomic_file(ticket_file, third)
            time.sleep(1.3)
            assert not connect(port, context, revoke)[1]
            stable, _, _ = connect(port, context)
            atomic_file(ticket_file, "invalid\n")
            time.sleep(1.3)
            assert connect(port, context, stable)[1]
            repair, _, _ = connect(port, context)
            atomic_file(ticket_file, third)
            time.sleep(1.3)
            assert connect(port, context, repair)[1]
        else:
            time.sleep(9)
            assert not connect(port, context, expiry)[1]
        changed, reused, _ = connect(port, context)
        assert changed.has_ticket and not reused
        config["ssl-session-resumption"]["lifetime"] = 9
        config["hosts"]["localhost"]["paths"]["/"]["file.dir"] = "old"
        path.write_text(json.dumps(config), encoding="ascii")
        os.kill(pid, signal.SIGHUP)
        wait_until(lambda: connect(port, context)[2] == b"old\n")
        assert not connect(port, context, changed)[1]
        print(f"{mode} {version.name} {store}: overlap, changed policy and expiry/revocation passed")
    finally:
        stop(process, pid, pidfile)


def main():
    binary = str(Path(sys.argv[1]).absolute())
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        for mode, store in (("master", "internal"), ("daemon", "file")):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                generate_site(root)
                test_managed(binary, root, mode, version, store)


if __name__ == "__main__":
    main()
