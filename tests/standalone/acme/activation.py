"""Isolated local custom-loader lifecycle and TLS generation fixture."""
import hashlib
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

OPENSSL = os.environ.get("OPENSSL", "openssl")
NAMES = ("alpha.acme.test", "beta.acme.test")
TOKEN = "fixture_token"
AUTHORIZATION = b"fixture_token.fixture_thumbprint"


def eventually(action, seconds=15):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            answer = action()
            if answer:
                return answer
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            last = exc
        time.sleep(0.1)
    raise AssertionError(f"fixture condition timed out: {last}")


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def cert(root, name, serial):
    chain, key = root / f"{name}.crt", root / f"{name}.key"
    subprocess.run([
        OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
        "-addext", "basicConstraints=CA:FALSE", "-set_serial", str(serial),
        "-out", str(chain), "-keyout", str(key),
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    key.chmod(0o600)
    return chain, key


def tls_body(port_number, name, trust):
    context = ssl.create_default_context(cafile=str(trust))
    with socket.create_connection(("127.0.0.1", port_number), timeout=1) as sock:
        with context.wrap_socket(sock, server_hostname=name) as secured:
            digest = hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()
            secured.sendall(f"GET /body.txt HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            response = http.client.HTTPResponse(secured)
            response.begin()
            assert response.status == 200
            return digest, response.read()


def challenge(port_number, target, host=NAMES[0]):
    connection = http.client.HTTPConnection("127.0.0.1", port_number, timeout=1)
    try:
        connection.request("GET", target, headers={"Host": host})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def loader_script(root):
    script = root / "loader.py"
    script.write_text(f"""#!{sys.executable}
import os, pathlib, select, signal, sys, time, shutil
root = pathlib.Path(__file__).parent
args = sys.argv[1:]
if args == ["--check"]:
    sys.exit(0)
assert args[0] == "--pid" and args[2] == "--directory" and args[4:6] == ["--email", "tls-admin@example.test"]
assert tuple(args[6:]) == {NAMES!r}
receiver = int(args[1])
directory = pathlib.Path(args[3])
(root / "loader-pid").write_text(str(os.getpid()))
challenge = directory / "webroot/.well-known/acme-challenge"
(challenge / "{TOKEN}").write_bytes({AUTHORIZATION!r})
(challenge / "{TOKEN}").chmod(0o644)
last = ""
while True:
    if select.select([sys.stdin], [], [], 0.05)[0] and not sys.stdin.read(1):
        break
    command = (root / "command").read_text() if (root / "command").exists() else ""
    if not command or command == last:
        continue
    last = command
    if command != "duplicate":
        for name in {NAMES!r}:
            for suffix in (".crt", ".key"):
                source = root / command / (name + suffix)
                target = directory / "certificates" / (name + suffix)
                temporary = target.with_suffix(suffix + ".tmp")
                shutil.copyfile(source, temporary)
                temporary.chmod(0o600)
                os.replace(temporary, target)
    os.kill(receiver, signal.SIGHUP)
(root / "loader-stopped").write_text("EOF")
""")
    script.chmod(0o700)
    return script


def run(binary):
    with tempfile.TemporaryDirectory(prefix="silly-acme-activation-") as temporary:
        root = Path(temporary)
        public = root / "public"
        public.mkdir()
        (public / "body.txt").write_bytes(b"stable fixture body")
        slow_body = b"streaming fixture bytes\n" * 180000
        (public / "slow.txt").write_bytes(slow_body)
        for generation, base in (("first", 100), ("second", 200), ("invalid", 300)):
            output = root / generation
            output.mkdir()
            for index, name in enumerate(NAMES):
                cert(output, name, base + index)
        # Swap local fixture keys to exercise ordinary validation failure.
        invalid = root / "invalid"
        (invalid / f"{NAMES[0]}.key").write_bytes((invalid / f"{NAMES[1]}.key").read_bytes())
        loader_script(root)
        tls_port, challenge_port = port(), port()
        config = root / "site.yaml"
        config.write_text(f"""
acme:
  email: tls-admin@example.test
  accept-tos: YES
  loader: ./loader.py
  state-dir: ./state
  challenge-port: {challenge_port}
hosts:
  {NAMES[0]}:
    listen: {{host: 127.0.0.1, port: {tls_port}, ssl: {{}}}}
    paths:
      /: {{file.dir: ./public}}
  {NAMES[1]}:
    listen: {{host: 127.0.0.1, port: {tls_port}, ssl: {{}}}}
    paths:
      /: {{file.dir: ./public}}
""")
        test = subprocess.run([binary, "-t", "-c", str(config)], capture_output=True, text=True, check=True)
        assert "first issuance pending" in test.stdout
        assert not (root / "state").exists()
        subprocess.run([binary, "-t", "--check-bind", "-c", str(config)], check=True)
        assert not (root / "state").exists()
        worker = subprocess.run([binary, "-m", "worker", "-c", str(config)], capture_output=True, text=True)
        assert worker.returncode and "-m master" in worker.stderr
        log_path = root / "server.log"
        with log_path.open("w+") as log:
            process = subprocess.Popen([binary, "-m", "master", "-c", str(config)], stdout=log, stderr=log)
            try:
                path = "/.well-known/acme-challenge/" + TOKEN
                eventually(lambda: challenge(challenge_port, path, NAMES[0] + f":{challenge_port}") == (200, AUTHORIZATION))
                for bad_path, host in ((path, "other.acme.test"), (path + "/extra", NAMES[0]),
                                       ("/body.txt", NAMES[0]), (path.replace(TOKEN, "fixture%5ftoken"), NAMES[0])):
                    assert challenge(challenge_port, bad_path, host)[0] != 200
                (root / "command").write_text("first")
                old = {}
                for name in NAMES:
                    old[name] = eventually(lambda: tls_body(tls_port, name, root / "first" / f"{name}.crt"))
                    assert old[name][1] == b"stable fixture body"
                namespace = next((root / "state").iterdir())
                manifest = namespace / "selected"
                original = manifest.read_bytes()
                (root / "command").write_text("invalid")
                eventually(lambda: "invalid credential set rejected" in log_path.read_text())
                assert manifest.read_bytes() == original
                for name in NAMES:
                    assert tls_body(tls_port, name, root / "first" / f"{name}.crt") == old[name]
                slow_context = ssl.create_default_context(cafile=str(root / "first" / f"{NAMES[0]}.crt"))
                with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as incoming:
                    with slow_context.wrap_socket(incoming, server_hostname=NAMES[0]) as secured:
                        secured.sendall(f"GET /slow.txt HTTP/1.1\r\nHost: {NAMES[0]}\r\nConnection: close\r\n\r\n".encode())
                        response = http.client.HTTPResponse(secured)
                        response.begin()
                        assert response.status == 200
                        prefix = response.read(1024)
                        (root / "command").write_text("second")
                        for name in NAMES:
                            new = eventually(lambda: tls_body(tls_port, name, root / "second" / f"{name}.crt"))
                            assert new[0] != old[name][0] and new[1] == old[name][1]
                        assert hashlib.sha256(prefix + response.read()).digest() == hashlib.sha256(slow_body).digest()
                committed = manifest.read_bytes()
                assert committed != original
                (root / "command").write_text("duplicate")
                time.sleep(1.5)
                assert manifest.read_bytes() == committed
                for item in (namespace / f"set-{int(committed)}").glob("*"):
                    assert item.stat().st_mode & 0o077 == 0
            finally:
                process.send_signal(signal.SIGTERM)
                try:
                    assert process.wait(15) == 0
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
                if sys.exc_info()[0] is not None:
                    print(log_path.read_text(), file=sys.stderr)
        assert (root / "loader-stopped").read_text() == "EOF"
        # Cached boot with the helper never issuing fresh artifacts.
        (root / "command").unlink()
        with log_path.open("a") as log:
            process = subprocess.Popen([binary, "-m", "master", "-c", str(config)], stdout=log, stderr=log)
            try:
                for name in NAMES:
                    assert eventually(lambda: tls_body(tls_port, name, root / "second" / f"{name}.crt"))[1] == b"stable fixture body"
                assert manifest.read_bytes() == committed
            finally:
                process.terminate()
                assert process.wait(15) == 0
    print("ACME custom loader challenge, validation, activation, duplicate and cached restart passed")


if __name__ == "__main__":
    run(sys.argv[1])
