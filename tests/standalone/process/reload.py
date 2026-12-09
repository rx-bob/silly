"""Public standalone managed lifecycle fixture (temporary files, local clients)."""
import hashlib
import http.client
import email.utils
import os
import pathlib
import re
import resource
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

def wait_for(check, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.02)
    raise AssertionError("deadline expired")

def connect(port, timeout, tls=None):
    if tls:
        return http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=tls)
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def get(port, host="a.test", tls=None):
    connection = connect(port, 1, tls)
    try:
        connection.request("GET", "/index.txt", headers={"Host": host})
        response = connection.getresponse()
        assert response.status == 200
        return response.read()
    finally:
        connection.close()

def children(master):
    records = subprocess.check_output(["ps", "-Ao", "pid=,ppid="], text=True)
    return [int(pid) for pid, parent in (line.split() for line in records.splitlines())
            if int(parent) == master]

def running_image(pid, inode, events):
    if sys.platform.startswith("linux"):
        return f"{pid} I {inode}" in events.read_text().splitlines()
    result = subprocess.run(["lsof", "-a", "-p", str(pid), "-d", "txt", "-Fi"],
                            text=True, capture_output=True, timeout=3)
    return f"i{inode}" in result.stdout.splitlines()

def configure(port, root, tls=False, server_name=None):
    credentials = ", ssl: {certificate-file: cert.pem, key-file: key.pem}" if tls else ""
    identity = f"server-name: {server_name}\n" if server_name else ""
    site_header = server_name or "public"
    return f"""listen: {{host: 127.0.0.1, port: {port}{credentials}}}
pid-file: silly.pid
error-log: error.log
{identity}proxy.emit-missing-date-header: OFF
header.set: "X-Site: {site_header}"
header.add:
  - "X-Optional:"
  - "X-Gone: transient"
header.setifempty:
  header: "X-Optional: must-not-replace-present-empty"
  when: all
header.unset: [X-Gone, x-obsolete]
hosts:
  a.test:
    header.add: "X-Host: a"
    paths:
      /sequence:
        - header.add: "X-Sequence: first"
          file.dir: empty
        - header.append: "X-Sequence: second"
          file.dir: {root}
      /:
        header.merge: "Vary: Origin"
        file.dir: {root}
  b.test:
    paths:
      /:
        file.dir: new
"""

def check_date(value, started, finished):
    parsed = email.utils.parsedate_to_datetime(value).timestamp()
    assert started - 2 <= parsed <= finished + 2, (value, started, finished)

def wire_response(port, path, expected_status, expected_server, tls=None, headers=None):
    connection = connect(port, 2, tls)
    try:
        started = time.time()
        request_headers = {"Host": "a.test"}
        if headers:
            request_headers.update(headers)
        connection.request("GET", path, headers=request_headers)
        response = connection.getresponse()
        response_headers = response.getheaders()
        body = response.read()
        finished = time.time()
        selected = [(name, value) for name, value in response_headers if name.lower() == "server"]
        dates = [value for name, value in response_headers if name.lower() == "date"]
        assert response.status == expected_status, (path, response.status)
        expected = []
        if expected_server:
            expected = [("Server", expected_server)]
        assert selected == expected, selected
        assert len(dates) == 1, (path, dates)
        check_date(dates[0], started, finished)
        return response_headers, body
    finally:
        connection.close()

def identity_cases(port, server_name, expected_body, tls=None, expected_site="public"):
    headers, body = wire_response(port, "/index.txt", 200, server_name, tls)
    assert body == expected_body, body
    assert [(name.lower(), value) for name, value in headers if name.lower() == "x-site"] == [
        ("x-site", expected_site)]
    assert [value for name, value in headers if name.lower() == "x-optional"] == [""]
    assert not [value for name, value in headers if name.lower() == "x-gone"]
    assert [(name.lower(), value) for name, value in headers if name.lower() == "x-host"] == [
        ("x-host", "a")]
    vary = [value for name, value in headers if name.lower() == "vary"]
    assert len(vary) == 1 and "Origin" in [token.strip() for token in vary[0].split(",")], vary
    sequence_headers, sequence_body = wire_response(port, "/sequence/index.txt", 200,
                                                    server_name, tls)
    assert sequence_body == expected_body
    assert [value for name, value in sequence_headers if name.lower() == "x-sequence"] == [
        "first, second"]
    last_modified = next(value for name, value in headers if name.lower() == "last-modified")
    _, not_modified = wire_response(port, "/index.txt", 304, server_name, tls,
                                    {"If-Modified-Since": last_modified})
    assert not_modified == b""
    wire_response(port, "/missing.txt", 404, server_name, tls)

def repeated_identity(port, server_name, expected_body, tls=None):
    observations = []
    connection = connect(port, 2, tls)
    try:
        for _ in range(32):
            started = time.time()
            connection.request("GET", "/index.txt", headers={
                "Host": "a.test",
                "Connection": "keep-alive",
            })
            response = connection.getresponse()
            headers = response.getheaders()
            body = response.read()
            finished = time.time()
            assert response.status == 200 and body == expected_body
            servers = [value for name, value in headers if name.lower() == "server"]
            dates = [value for name, value in headers if name.lower() == "date"]
            expected_servers = []
            if server_name:
                expected_servers.append(server_name)
            assert servers == expected_servers
            assert len(dates) == 1
            check_date(dates[0], started, finished)
            assert connection.sock is not None
            observations.append((int(email.utils.parsedate_to_datetime(dates[0]).timestamp()), dates[0]))
    finally:
        connection.close()
    for _ in range(32):
        headers, body = wire_response(port, "/index.txt", 200, server_name, tls)
        assert body == expected_body
        date = next(value for name, value in headers if name.lower() == "date")
        observations.append((int(email.utils.parsedate_to_datetime(date).timestamp()), date))
    by_second = {}
    for second, value in observations:
        if second in by_second:
            assert by_second[second] == value
        by_second[second] = value
    print(f"64 current Dates across one reused and 32 fresh connections; seconds={len(by_second)}")

def observation_env(cwd):
    source = pathlib.Path(__file__).with_name("managed_observation.c")
    library = cwd / ("observer.dylib" if sys.platform == "darwin" else "observer.so")
    flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC", "-ldl"]
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", *flags, str(source), "-o", str(library)],
                   check=True, timeout=20)
    events = cwd / "observations"
    events.touch()
    if os.geteuid() == 0:
        import pwd
        account = pwd.getpwnam("nobody")
        os.chown(events, account.pw_uid, account.pw_gid)
        cwd.chmod(0o755)
    env = dict(os.environ)
    env["DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"] = str(library)
    env["SILLY_MANAGED_TEST_OBSERVATIONS"] = str(events)
    env["SILLY_MANAGED_TEST_PAUSE_GATE"] = str(cwd / "pause-gate")
    return env, events

def steady_traffic(port, expected, events, master, tls=None):
    def setup_events():
        return [line for line in events.read_text().splitlines() if not line.endswith(" A")]
    prior = setup_events()
    assert any(line.endswith(" S") for line in prior)
    assert any(line.endswith(" B") for line in prior)
    assert any(line.endswith(" M") for line in prior)
    connection = connect(port, 2, tls)
    try:
        for _ in range(32):
            connection.request("GET", "/index.txt", headers={"Host": "a.test"})
            response = connection.getresponse()
            assert response.status == 200 and response.read() == expected
        assert connection.sock is not None
    finally:
        connection.close()
    for _ in range(32):
        assert get(port, tls=tls) == expected
    assert setup_events() == prior
    assert f"{master} A" not in events.read_text().splitlines()
    print("64 requests; zero additional setup or control sends, zero master accepts")

def run(binary, mode, replacement=None, use_tls=False):
    with tempfile.TemporaryDirectory(prefix="silly-managed-") as directory:
        cwd = pathlib.Path(directory)
        entry = cwd / "server"
        shutil.copy2(binary, entry)
        original_image = entry.stat().st_ino
        env, events = observation_env(cwd)
        for name in ("old", "new"):
            (cwd / name).mkdir()
            (cwd / name / "index.txt").write_text(name)
        (cwd / "empty").mkdir()
        body = b"old generation\n" * (1024 * 1024)
        (cwd / "old" / "large.txt").write_bytes(body)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        tls = None
        if use_tls:
            openssl = os.environ.get("OPENSSL", "openssl")
            subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", str(cwd / "key.pem"),
                            "-out", str(cwd / "cert.pem")], check=True, capture_output=True, timeout=20)
            tls = ssl.create_default_context(cafile=str(cwd / "cert.pem"))
            tls.check_hostname = False
        conf = cwd / "silly.conf"
        include = cwd / "root.yml"
        include.write_text("old\n")
        conf.write_text(configure(port, "old", use_tls).replace("file.dir: old", "file.dir: !file root.yml"))
        checked = subprocess.run([str(entry), "-t"], cwd=cwd, capture_output=True, timeout=15)
        assert checked.returncode == 0, checked.stderr
        assert not (cwd / "silly.pid").exists()
        assert not (cwd / "error.log").exists()
        proc = None
        master = None
        try:
            if mode == "daemon":
                result = subprocess.run([str(entry), "-m", mode], cwd=cwd, capture_output=True, timeout=20, env=env)
                assert result.returncode == 0, result.stderr
            else:
                proc = subprocess.Popen([str(entry), "-m", mode], cwd=cwd, env=env)
            wait_for(lambda: get(port, tls=tls) == b"old")
            version = subprocess.check_output([str(entry), "-v"], cwd=cwd, text=True, timeout=5)
            release = re.search(r"Release: (\S+)", version)
            assert release, version
            default_server = f"silly/{release.group(1)}"
            identity_cases(port, default_server, b"old", tls)
            repeated_identity(port, default_server, b"old", tls)
            pidfile = cwd / "silly.pid"
            master = int(pidfile.read_text())
            inode = pidfile.stat().st_ino
            if proc:
                assert proc.pid == master
            assert get(port, "b.test", tls) == b"new"
            connection = connect(port, 2, tls)
            try:
                connection.request("GET", "/index.txt", headers={"Host": "b.test"})
                response = connection.getresponse()
                b_headers = response.getheaders()
                assert response.status == 200 and response.read() == b"new"
                assert [value for name, value in b_headers if name.lower() == "x-site"] == ["public"]
                assert not [value for name, value in b_headers if name.lower() == "x-host"]
            finally:
                connection.close()
            if replacement:
                old_worker = wait_for(lambda: next((pid for pid in children(master)
                                                      if running_image(pid, original_image, events)), None))
            else:
                old_worker = wait_for(lambda: next(iter(children(master)), None))
            assert running_image(master, original_image, events)
            if os.geteuid() == 0:
                worker_uid = subprocess.check_output(["ps", "-o", "uid=", "-p", str(old_worker)], text=True)
                assert int(worker_uid.strip()) != 0
                if use_tls:
                    assert (cwd / "key.pem").stat().st_mode & 0o077 == 0
            steady_traffic(port, b"old", events, master, tls)

            old = connect(port, 15, tls)
            staged_at = time.time()
            old.request("GET", "/large.txt", headers={"Host": "a.test"})
            response = old.getresponse()
            assert response.status == 200
            staged_headers = response.getheaders()
            assert [(name, value) for name, value in staged_headers if name.lower() == "server"] == [
                ("Server", default_server)]
            staged_dates = [value for name, value in staged_headers if name.lower() == "date"]
            assert len(staged_dates) == 1
            check_date(staged_dates[0], staged_at, time.time())
            begin = response.read(32768)
            assert begin == body[:32768]
            include.write_text("new\n")
            if replacement:
                assert pathlib.Path(binary).read_bytes() != pathlib.Path(replacement).read_bytes()
                shutil.copy2(replacement, cwd / "replacement")
                os.replace(cwd / "replacement", entry)
            observed = []
            failures = []
            ready = threading.Event()
            stop = threading.Event()
            reloaded = configure(port, "old", use_tls, "new-edge").replace(
                "file.dir: old", "file.dir: !file root.yml")
            def clients():
                while not stop.is_set() and len(observed) < 512:
                    try:
                        observed.append(get(port, tls=tls))
                    except (OSError, http.client.HTTPException) as error:
                        failures.append(str(error))
                    ready.set()
                    time.sleep(0.01)
            traffic = threading.Thread(target=clients)
            traffic.start()
            try:
                assert ready.wait(3)
                conf.write_text(reloaded)
                os.kill(master, signal.SIGHUP)
                wait_for(lambda: b"new" in observed)
            finally:
                stop.set()
                traffic.join(timeout=3)
            assert not traffic.is_alive() and not failures, failures
            assert set(observed) == {b"old", b"new"}, observed
            print(f"reload traffic: {len(observed)} responses; zero failed connections; "
                  f"old/new hashes {[hashlib.sha256(value).hexdigest() for value in sorted(set(observed))]}")
            assert pidfile.stat().st_ino == inode and int(pidfile.read_text()) == master
            if replacement:
                new_image = entry.stat().st_ino
                assert new_image != original_image
                new_worker = wait_for(lambda: next((pid for pid in children(master)
                                                     if running_image(pid, new_image, events)), None))
                assert new_worker != old_worker
                if os.geteuid() == 0:
                    worker_uid = subprocess.check_output(["ps", "-o", "uid=", "-p", str(new_worker)], text=True)
                    assert int(worker_uid.strip()) != 0
                assert running_image(master, original_image, events)
                print(f"{mode}: executable inode {original_image} -> {new_image}, worker {old_worker} -> {new_worker}")

            identity_cases(port, "new-edge", b"new", tls, expected_site="new-edge")
            assert [(name, value) for name, value in staged_headers if name.lower() == "server"] == [
                ("Server", default_server)]

            digest = hashlib.sha256(begin + response.read()).digest()
            assert digest == hashlib.sha256(body).digest()
            old.close()
            wait_for(lambda: old_worker not in children(master))
            steady_traffic(port, b"new", events, master, tls)
            good = configure(port, "old", use_tls)
            log = cwd / "error.log"

            def rejected(*expected_diagnostics):
                prior = log.read_text()
                os.kill(master, signal.SIGHUP)
                wait_for(lambda: log.read_text().count("candidate preparation or handoff failed")
                         > prior.count("candidate preparation or handoff failed"))
                assert get(port, tls=tls) == b"new"
                assert int(pidfile.read_text()) == master and pidfile.stat().st_ino == inode
                identity_cases(port, "new-edge", b"new", tls, expected_site="new-edge")
                if expected_diagnostics:
                    diagnostic = log.read_text()[len(prior):]
                    assert any(message in diagnostic for message in expected_diagnostics), diagnostic

            conf.write_text("malformed: [")
            assert subprocess.run([str(entry), "-t"], cwd=cwd, capture_output=True,
                                  timeout=15).returncode != 0
            rejected()
            conf.write_text(good.replace("header.set: \"X-Site: public\"",
                                         "header.set: \"Content-Length: 4\""))
            assert subprocess.run([str(entry), "-t"], cwd=cwd, capture_output=True,
                                  timeout=15).returncode != 0
            rejected("protected", "invalid")
            conf.write_text(good.replace("file.dir: old", "file.dir: missing"))
            rejected()
            alternate_port = port + 1
            if port == 65535:
                alternate_port = port - 1
            for text in (good.replace("pid-file: silly.pid", "pid-file: different.pid"),
                         good.replace(f"port: {port}", f"port: {alternate_port}"),
                         good.replace("error-log: error.log", "error-log: different.log")):
                conf.write_text(text)
                rejected("restart required")
                assert not (cwd / "different.pid").exists()
                assert not (cwd / "different.log").exists()
            if use_tls:
                subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                "-subj", "/CN=other", "-keyout", str(cwd / "other-key.pem"),
                                "-out", str(cwd / "other-cert.pem")],
                               check=True, capture_output=True, timeout=20)
                conf.write_text(good.replace("key-file: key.pem", "key-file: other-key.pem"))
                rejected()
            conf.write_text(good)
            assert subprocess.run([str(entry), "-t"], cwd=cwd, capture_output=True,
                                  timeout=15).returncode == 0
            active_worker = wait_for(lambda: next(iter(children(master)), None))
            gate = cwd / "pause-gate"
            gate.touch()
            prior_failures = log.read_text().count("candidate preparation or handoff failed")
            queued = None
            try:
                os.kill(master, signal.SIGHUP)
                wait_for(lambda: f"{active_worker} Q" in events.read_text().splitlines(), timeout=5)
                candidate_worker = wait_for(lambda: next(
                    (pid for pid in children(master) if pid != active_worker), None), timeout=5)
                queued = socket.create_connection(("127.0.0.1", port), timeout=15)
                os.kill(candidate_worker, signal.SIGKILL)
                gate.unlink()
                wait_for(lambda: log.read_text().count("candidate preparation or handoff failed") > prior_failures)
                if tls:
                    queued = tls.wrap_socket(queued, server_hostname="localhost")
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                connection.sock = queued
                try:
                    connection.request("GET", "/index.txt", headers={"Host": "a.test"})
                    response = connection.getresponse()
                    assert response.status == 200 and response.read() == b"new"
                finally:
                    connection.close()
            finally:
                gate.unlink(missing_ok=True)
                if queued is not None:
                    queued.close()
            wait_for(lambda: get(port, tls=tls) == b"new")
            assert active_worker in children(master)
            assert candidate_worker not in children(master)
            assert int(pidfile.read_text()) == master and pidfile.stat().st_ino == inode
            print("Candidate exit during paused-owner handoff restores old worker and serves queued connection")
            saved = cwd / "good-server"
            os.rename(entry, saved)
            rejected("replacement spawn failed", "candidate settings send failed", "invalid candidate readiness")
            entry.write_bytes(b"not an executable")
            rejected("replacement spawn failed", "candidate settings send failed", "invalid candidate readiness")
            os.replace(saved, entry)
            os.kill(master, signal.SIGHUP)
            wait_for(lambda: get(port, tls=tls) == b"old")
            identity_cases(port, default_server, b"old", tls)
            assert int(pidfile.read_text()) == master and pidfile.stat().st_ino == inode
            print(f"{mode} ({'TLS' if use_tls else 'plain'}): old SHA256 {digest.hex()}, reload/rollback/retry stable PID {master}")
            os.kill(master, signal.SIGHUP)
            os.kill(master, signal.SIGHUP)
        except Exception:
            if (cwd / "error.log").exists():
                print((cwd / "error.log").read_text(), file=sys.stderr)
            raise
        finally:
            if master is not None:
                os.kill(master, signal.SIGTERM)
                wait_for(lambda: not (cwd / "silly.pid").exists(), timeout=40)
            if proc:
                if proc.poll() is None:
                    proc.terminate()
                assert proc.wait(timeout=40) == 0

def unix_listener(binary):
    with tempfile.TemporaryDirectory(prefix="silly-unix-managed-") as directory:
        cwd = pathlib.Path(directory)
        for name in ("old", "new"):
            (cwd / name).mkdir()
            (cwd / name / "index.txt").write_text(name)
        (cwd / "empty").mkdir()
        if os.geteuid() == 0:
            cwd.chmod(0o755)
        path = cwd / "service.sock"
        conf = cwd / "silly.conf"
        text = configure(8080, "old").replace(
            "listen: {host: 127.0.0.1, port: 8080}", "listen: {type: unix, port: service.sock}")
        conf.write_text(text)
        proc = subprocess.Popen([binary, "-m", "master"], cwd=cwd)
        def request():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(1)
                client.connect(str(path))
                client.sendall(b"GET /index.txt HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
                chunks = []
                while True:
                    chunk = client.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                return b"".join(chunks).split(b"\r\n\r\n", 1)[-1]
        try:
            wait_for(lambda: request() == b"old")
            inode = path.stat().st_ino
            conf.write_text(text.replace("file.dir: old", "file.dir: new"))
            proc.send_signal(signal.SIGHUP)
            wait_for(lambda: request() == b"new")
            assert path.stat().st_ino == inode
            # Displacing the pathname must not allow cleanup to unlink a foreign entry.
            path.rename(cwd / "displaced.sock")
            path.write_text("foreign")
            proc.terminate()
            assert proc.wait(timeout=40) == 0
            assert path.read_text() == "foreign"
            assert not (cwd / "silly.pid").exists()
            print("Unix listener inode retained across reload; foreign replacement preserved")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=40)

def replica_exit(binary):
    with tempfile.TemporaryDirectory(prefix="silly-managed-replica-") as directory:
        cwd = pathlib.Path(directory)
        if os.geteuid() == 0:
            cwd.chmod(0o755)
        for name in ("old", "new"):
            (cwd / name).mkdir()
            (cwd / name / "index.txt").write_text(name)
        (cwd / "empty").mkdir()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        (cwd / "silly.conf").write_text(configure(port, "old"))
        proc = subprocess.Popen([binary, "-m", "master"], cwd=cwd)
        try:
            wait_for(lambda: get(port) == b"old")
            worker = wait_for(lambda: next(iter(children(proc.pid)), None))
            os.kill(worker, signal.SIGTERM)
            assert proc.wait(timeout=40) != 0
            assert not (cwd / "silly.pid").exists()
            assert "active worker exited unexpectedly" in (cwd / "error.log").read_text()
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", port))
            print("Unexpected active worker exit is diagnosed and master ownership released")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=40)


def descriptor_roles(binary, use_tls=False):
    with tempfile.TemporaryDirectory(prefix="silly-managed-budget-") as directory:
        cwd = pathlib.Path(directory)
        if os.geteuid() == 0:
            cwd.chmod(0o755)
        for name in ("old", "new"):
            (cwd / name).mkdir()
            (cwd / name / "index.txt").write_text(name)
        (cwd / "empty").mkdir()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        conf = cwd / "silly.conf"
        tls = None
        if use_tls:
            openssl = os.environ.get("OPENSSL", "openssl")
            subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", str(cwd / "key.pem"), "-out", str(cwd / "cert.pem")],
                           check=True, capture_output=True, timeout=20)
            tls = ssl.create_default_context(cafile=str(cwd / "cert.pem"))
        text = configure(port, "old", use_tls) + "max-connections: 8\n"
        conf.write_text(text)
        log = cwd / "error.log"
        def limits(hard):
            def apply_limits():
                resource.setrlimit(resource.RLIMIT_NOFILE, (16, hard))
            return apply_limits

        probe = subprocess.run([binary, "-m", "master"], cwd=cwd,
                               preexec_fn=limits(20), capture_output=True, timeout=25)
        assert probe.returncode != 0
        assert not (cwd / "silly.pid").exists()
        diagnostic = log.read_text()
        match = re.search(r"insufficient hard limit.*required/minimum target (\d+)", diagnostic)
        assert match, diagnostic
        target = int(match.group(1))
        assert target > 20
        log.unlink()
        proc = subprocess.Popen([binary, "-m", "master"], cwd=cwd, preexec_fn=limits(target))
        try:
            wait_for(lambda: get(port, tls=tls) == b"old")
            conf.write_text(text.replace("max-connections: 8", "max-connections: 9")
                            .replace("file.dir: old", "file.dir: new"))
            proc.send_signal(signal.SIGHUP)
            wait_for(lambda: "candidate preparation or handoff failed" in (cwd / "error.log").read_text())
            assert get(port, tls=tls) == b"old"
            assert re.search(rf"insufficient hard limit.*required/minimum target {target + 1}\b", log.read_text())
            conf.write_text(text.replace("file.dir: old", "file.dir: new"))
            proc.send_signal(signal.SIGHUP)
            wait_for(lambda: get(port, tls=tls) == b"new")
            print(f"managed worker ({'TLS tickets' if use_tls else 'plain'}) hard nofile={target} permits exact target, rejects one-below replacement")
        finally:
            if proc.poll() is None:
                proc.terminate()
                assert proc.wait(timeout=40) == 0

if __name__ == "__main__":
    arguments = [arg for arg in sys.argv[1:] if arg != "--tls"]
    run(os.path.abspath(arguments[0]), "master", arguments[1] if len(arguments) > 1 else None,
        use_tls="--tls" in sys.argv)
    if "--tls" in sys.argv:
        descriptor_roles(os.path.abspath(arguments[0]), use_tls=True)
    else:
        unix_listener(os.path.abspath(arguments[0]))
        descriptor_roles(os.path.abspath(arguments[0]))
        replica_exit(os.path.abspath(arguments[0]))
