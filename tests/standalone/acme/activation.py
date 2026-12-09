"""Isolated local custom-loader lifecycle and TLS generation fixture."""
from collections import Counter
import contextlib
import email.utils
import hashlib
import http.client
import os
import pwd
import resource
from pathlib import Path
import signal
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).parent.parent / "descriptor"))
import descriptor_worker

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


def ticket_session(port_number, name, context, session=None):
    with socket.create_connection(("127.0.0.1", port_number), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname=name, session=session) as secured:
            secured.sendall(f"GET /body.txt HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            response = bytearray()
            while True:
                chunk = secured.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
            assert response.startswith(b"HTTP/1.1 200 ")
            assert response.endswith(b"stable fixture body")
            return secured.session, secured.session_reused


def ticket_handoff(port_number, name, trust, master):
    saved = []
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        context = ssl.create_default_context(cafile=str(trust))
        context.minimum_version = version
        context.maximum_version = version
        session, reused = ticket_session(port_number, name, context)
        assert session.has_ticket and not reused
        saved.append((context, session))
    original = owned_process_ids(master)
    os.kill(master, signal.SIGHUP)
    eventually(lambda: bool(owned_process_ids(master) - original))
    time.sleep(0.8)
    for context, session in saved:
        assert ticket_session(port_number, name, context, session)[1]
    print("ACME compatible HUP retained ordinary TLS1.2 and TLS1.3 sessions")


def challenge(port_number, target, host=NAMES[0]):
    connection = http.client.HTTPConnection("127.0.0.1", port_number, timeout=1)
    try:
        connection.request("GET", target, headers={"Host": host})
        response = connection.getresponse()
        assert response.getheader("Server") == "acme-edge"
        parsed_date = email.utils.parsedate_to_datetime(response.getheader("Date"))
        assert abs(time.time() - parsed_date.timestamp()) < 10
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


def observe_setup(root):
    library = root / ("observer.dylib" if sys.platform == "darwin" else "observer.so")
    source = Path(__file__).with_name("observation.c")
    flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC", "-ldl"]
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", *flags, str(source), "-o", str(library)], check=True)
    events = root / "observations"
    events.touch()
    if os.geteuid() == 0:
        root.chmod(0o755)
        nobody = pwd.getpwnam("nobody")
        os.chown(events, nobody.pw_uid, nobody.pw_gid)
    env = dict(os.environ, SILLY_ACME_OBSERVATIONS=str(events), SILLY_ACME_STATE=str(root / "state"))
    env["DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"] = str(library)
    return env, events


def descriptor_counts(pid):
    if sys.platform == "darwin":
        result = subprocess.run(["lsof", "-a", "-p", str(pid), "-Ff"], capture_output=True, text=True, check=True)
        return sum(line[1:].isdigit() for line in result.stdout.splitlines() if line.startswith("f"))
    return len(list(Path(f"/proc/{pid}/fd").iterdir()))


def owned_process_ids(pid):
    output = subprocess.check_output(["ps", "-axo", "pid=,ppid="], text=True)
    pairs = [tuple(map(int, line.split())) for line in output.splitlines()]
    owned = {pid}
    while True:
        children = {child for child, parent in pairs if parent in owned}
        if children <= owned:
            break
        owned |= children
    return owned


def owned_processes(pid):
    return {child: descriptor_counts(child) for child in owned_process_ids(pid)}


def request_workload(port_number, name, trust, pid, events, label):
    time.sleep(0.8)
    descriptors = owned_processes(pid)
    start = len(events.read_bytes())
    trust_context = ssl.create_default_context(cafile=str(trust))
    with socket.create_connection(("127.0.0.1", port_number), timeout=5) as raw:
        with trust_context.wrap_socket(raw, server_hostname=name) as secured:
            for _ in range(32):
                secured.sendall(f"GET /body.txt HTTP/1.1\r\nHost: {name}\r\n\r\n".encode())
                response = http.client.HTTPResponse(secured)
                response.begin()
                assert response.status == 200 and response.read() == b"stable fixture body"
    for _ in range(32):
        assert tls_body(port_number, name, trust)[1] == b"stable fixture body"
    time.sleep(0.8)
    counts = Counter(events.read_bytes()[start:].decode())
    assert counts == {}, counts
    after = owned_processes(pid)
    assert after == descriptors, (descriptors, after)
    print(f"{label}: 32 reused + 32 fresh; ACME file, CA connect, supervisor IPC, challenge opens: 0; FD inventories {descriptors}")


def descriptor_limit(limit):
    def apply():
        resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
    return apply


def launcher_occupancy(binary, config):
    with tempfile.TemporaryDirectory(dir=config.parent) as directory:
        base = Path(directory)
        path = base / "descriptor-events"
        listener_path = base / "listener-events"
        library, ranges = descriptor_worker.build_observer(Path(binary).resolve(), base)
        event_fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            env = descriptor_worker.observer_env(Path(binary).resolve(), library, event_fd,
                                                listener_path, ranges)
            hard = 22
            result = descriptor_worker.run_limited(binary, ["-m", "master", "-c", str(config)],
                                                   config.parent, hard, hard, env, (event_fd,))
            assert result.returncode and "master descriptor budget unavailable" in result.stderr
            probes = [row for row in descriptor_worker.rows(path) if row[-1] == "p"]
            assert [row[1] for row in probes] == list(range(hard)), probes
            occupied = [row[1] for row in probes if row[0] >= 0]
            assert event_fd in occupied, occupied
            occupied.remove(event_fd)
            print(f"ACME real launcher occupied FD slots: {occupied}")
            return len(occupied)
        finally:
            os.close(event_fd)


def bootstrap_boundary(binary, config, challenge_port):
    args = [binary, "-m", "master", "-c", str(config)]
    occupied = launcher_occupancy(binary, config)
    target = occupied + 1 + 1 + 1 + 16 + 1
    failed = subprocess.run(args, preexec_fn=descriptor_limit(target - 1),
                            capture_output=True, text=True, timeout=10)
    assert failed.returncode and "master descriptor budget unavailable" in failed.stderr
    assert not (config.parent / "state").exists()
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(args, preexec_fn=descriptor_limit(target), stdout=output, stderr=output)
        try:
            path = "/.well-known/acme-challenge/" + TOKEN
            eventually(lambda: challenge(challenge_port, path) == (200, AUTHORIZATION))
            with contextlib.ExitStack() as held:
                for _ in range(15):
                    connection = http.client.HTTPConnection("127.0.0.1", challenge_port, timeout=1)
                    held.callback(connection.close)
                    connection.request("GET", path, headers={"Host": NAMES[0]})
                    response = connection.getresponse()
                    assert response.status == 200 and response.read() == AUTHORIZATION
                    assert connection.sock is not None
                assert challenge(challenge_port, path) == (200, AUTHORIZATION)
        finally:
            process.terminate()
            result = process.wait(15)
            output.seek(0)
            assert result == 0, output.read().decode()
    print(f"ACME real master hard limit {target - 1} rejected; exact {target} served HTTP-01 at 16 simultaneous connections")
    return occupied


def worker_boundary(binary, config, challenge_port, target):
    root = config.parent
    log_path = root / "boundary.log"
    command = root / "command"
    with log_path.open("w+") as output:
        process = subprocess.Popen([binary, "-m", "master", "-c", str(config)],
                                   preexec_fn=descriptor_limit(target - 1), stdout=output, stderr=output)
        try:
            path = "/.well-known/acme-challenge/" + TOKEN
            eventually(lambda: challenge(challenge_port, path) == (200, AUTHORIZATION))
            command.write_text("first")
            eventually(lambda: "insufficient hard limit" in log_path.read_text())
            assert not any((root / "state").rglob("selected"))
            assert challenge(challenge_port, path) == (200, AUTHORIZATION)
        finally:
            process.terminate()
            assert process.wait(15) == 0, log_path.read_text()
    command.unlink()
    shutil.rmtree(root / "state")
    print(f"ACME worker hard limit {target - 1} rejected candidate; challenge remained live")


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
        invalid = root / "invalid"
        (invalid / f"{NAMES[0]}.key").write_bytes((invalid / f"{NAMES[1]}.key").read_bytes())
        loader_script(root)
        tls_port, challenge_port = port(), port()
        config = root / "site.yaml"
        config.write_text(f"""
max-connections: 8
server-name: acme-edge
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
        occupied = bootstrap_boundary(binary, config, challenge_port)
        worker_target = occupied + 2 + 2 + 8 + 4 + 16 + 2 - 1
        worker_boundary(binary, config, challenge_port, worker_target)
        env, events = observe_setup(root)
        log_path = root / "server.log"
        with log_path.open("w+") as log:
            process = subprocess.Popen([binary, "-m", "master", "-c", str(config)], stdout=log, stderr=log, env=env,
                                       preexec_fn=descriptor_limit(worker_target))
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
                assert "F" in events.read_text() and "I" in events.read_text(), events.read_text()
                ticket_handoff(tls_port, NAMES[0], root / "first" / f"{NAMES[0]}.crt", process.pid)
                request_workload(tls_port, NAMES[0], root / "first" / f"{NAMES[0]}.crt",
                                 process.pid, events, "ACME enabled")
                cursor = len(events.read_bytes())
                assert challenge(challenge_port, path) == (200, AUTHORIZATION)
                challenge_counts = Counter(events.read_text()[cursor:])
                assert challenge_counts == {"H": 1}, challenge_counts
                print("challenge-only observation: 1 token open, 0 application ACME operations")

                blocked = namespace / ".selected.tmp"
                blocked.mkdir()
                (root / "command").write_text("second")
                eventually(lambda: "set activation failed" in log_path.read_text())
                assert manifest.read_bytes() == original
                for name in NAMES:
                    assert tls_body(tls_port, name, root / "first" / f"{name}.crt") == old[name]
                blocked.rmdir()
                original_config = config.read_text()
                config.write_text(original_config.replace(f"challenge-port: {challenge_port}",
                                                          f"challenge-port: {port()}"))
                (root / "command").write_text("duplicate")
                eventually(lambda: "candidate master settings differ" in log_path.read_text())
                assert manifest.read_bytes() == original
                config.write_text(original_config)
                for name in NAMES:
                    assert tls_body(tls_port, name, root / "first" / f"{name}.crt") == old[name]
                (root / "command").unlink()
                process.terminate()
                assert process.wait(15) == 0
                for name in NAMES:
                    for suffix in (".crt", ".key"):
                        source = root / "first" / (name + suffix)
                        target = namespace / "certificates" / (name + suffix)
                        target.write_bytes(source.read_bytes())
                process = subprocess.Popen([binary, "-m", "master", "-c", str(config)],
                                           stdout=log, stderr=log, env=env,
                                           preexec_fn=descriptor_limit(worker_target))
                for name in NAMES:
                    assert eventually(lambda: tls_body(tls_port, name, root / "first" / f"{name}.crt")) == old[name]
                assert manifest.read_bytes() == original
                eventually(lambda: challenge(challenge_port, path) == (200, AUTHORIZATION))
                print("ordinary manifest creation failure and candidate rejection preserved prior set across restart")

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
                print(f"ACME exact worker hard limit {worker_target} activated, renewed, and drained")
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
        manual = root / "manual.yaml"
        manual_port = port()
        manual.write_text(f"""
hosts:
  {NAMES[0]}:
    listen: {{host: 127.0.0.1, port: {manual_port}, ssl: {{certificate-file: ./first/{NAMES[0]}.crt, key-file: ./first/{NAMES[0]}.key}}}}
    paths:
      /: {{file.dir: ./public}}
""")
        with log_path.open("a") as log:
            process = subprocess.Popen([binary, "-m", "master", "-c", str(manual)], stdout=log, stderr=log, env=env)
            try:
                eventually(lambda: tls_body(manual_port, NAMES[0], root / "first" / f"{NAMES[0]}.crt"))
                request_workload(manual_port, NAMES[0], root / "first" / f"{NAMES[0]}.crt",
                                 process.pid, events, "ACME disabled")
            finally:
                process.terminate()
                assert process.wait(15) == 0

        (root / "command").unlink()
        with log_path.open("a") as log:
            process = subprocess.Popen([binary, "-m", "master", "-c", str(config)], stdout=log, stderr=log, env=env,
                                       preexec_fn=descriptor_limit(worker_target))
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
