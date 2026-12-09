"""Public managed-server ACME acceptance using Lego 4.26.0 and Pebble 2.10.3."""

import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.request
from pathlib import Path


HOSTS = ("alpha.acme.test", "beta.acme.test")
LOOPBACK = "127.0.0.1"


def port():
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


def wait(check, description, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            value = check()
            if value:
                return value
        except (ConnectionError, TimeoutError, ssl.SSLError, http.client.HTTPException, OSError):
            pass
        time.sleep(0.1)
    raise AssertionError(f"deadline waiting for {description}")


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class Forwarder(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        host = self.headers["Host"].split(":")[0]
        if host not in HOSTS or not self.path.startswith("/.well-known/acme-challenge/"):
            self.send_error(404)
            return
        token = self.path.rsplit("/", 1)[-1].encode("ascii")
        if self.server.deny:
            self.server.denied.set()
            self.send_error(503)
            return
        client = http.client.HTTPConnection(LOOPBACK, self.server.upstream, timeout=2)
        try:
            client.request("GET", self.path, headers={"Host": self.headers["Host"]})
            response = client.getresponse()
            body = response.read(1024)
            if response.status == 200 and re.fullmatch(re.escape(token) + rb"\.[a-zA-Z0-9_-]{43}", body):
                self.server.seen[host].add(hashlib.sha256(token).digest())
            self.send_response(response.status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            client.close()


def stop_daemon(pid, lease):
    if lease.exists() and lease.read_text().strip() == str(pid):
        os.kill(pid, signal.SIGTERM)
        wait(lambda: not lease.exists(), "cached daemon to retire its PID lease", 12)


def request_site(tls_port, name, trust):
    with socket.create_connection((LOOPBACK, tls_port), timeout=1) as raw:
        with trust.wrap_socket(raw, server_hostname=name) as sock:
            cert = sock.getpeercert()
            sock.sendall(f"GET /index.txt HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            assert reply.status == 200 and reply.read() == name.encode(), (reply.status, name)
            assert ("DNS", name) in cert["subjectAltName"]
            assert not cert.get("OCSP"), "Pebble advertises OCSP; verify its actual responder"
            return cert["serialNumber"]


def run(binary, tools, root, fail_test):
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl is required for the local CA transport certificate")
    tls_port, http_port, ca_port, ca_admin, dns_port, dns_admin = (port() for _ in range(6))
    assert len({tls_port, http_port, ca_port, ca_admin, dns_port, dns_admin}) == 6
    transport = root / "transport.pem"
    subprocess.run([openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "transport.key",
                    "-out", str(transport)], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   umask=0o077)
    trust = ssl.create_default_context(cafile=str(transport))
    fwd = http.server.ThreadingHTTPServer((LOOPBACK, 0), Forwarder)
    fwd.upstream = http_port
    fwd.deny = False
    fwd.denied = threading.Event()
    fwd.seen = {host: set() for host in HOSTS}
    thread = threading.Thread(target=fwd.serve_forever, daemon=True)
    thread.start()
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("PEBBLE_") or key.lower() in {"http_proxy", "https_proxy", "all_proxy"}:
            del env[key]
    env.update(PATH=str(tools) + os.pathsep + env["PATH"], PEBBLE_VA_NOSLEEP="1",
               PEBBLE_AUTHZREUSE="0", NO_PROXY="*")
    conf = {"pebble": {"listenAddress": f"{LOOPBACK}:{ca_port}",
                        "managementListenAddress": f"{LOOPBACK}:{ca_admin}", "certificate": str(transport),
                        "privateKey": str(root / "transport.key"), "httpPort": fwd.server_port,
                        "tlsPort": port(), "keyAlgorithm": "ecdsa", "retryAfter": {"authz": 1, "order": 1},
                        "profiles": {"default": {"description": "local renewal fixture", "validityPeriod": 45}}}}
    (root / "pebble.json").write_text(json.dumps(conf))
    directory = f"https://{LOOPBACK}:{ca_port}/dir"
    site = {"acme": {"email": "operator@acme.test", "accept-tos": "YES", "directory-url": directory,
                     "directory-ca-file": str(transport), "state-dir": str(root / "state"), "challenge-port": http_port},
            "pid-file": str(root / "site.pid"), "error-log": str(root / "site.log"), "hosts": {}}
    for name in HOSTS:
        files = root / name
        files.mkdir()
        (files / "index.txt").write_text(name)
        site["hosts"][name] = {"listen": {"host": LOOPBACK, "port": tls_port, "ssl": {}},
                               "paths": {"/": {"file.dir": str(files)}}}
    path = root / "site.json"
    path.write_text(json.dumps(site))
    with contextlib.ExitStack() as stack:
        stack.callback(fwd.server_close)
        stack.callback(fwd.shutdown)
        def launch(args, log, **kwargs):
            output = stack.enter_context((root / log).open("ab"))
            proc = subprocess.Popen(args, cwd=root, env=env, stdout=output, stderr=output, **kwargs)
            stack.callback(stop, proc)
            return proc
        launch([str(tools / "pebble-challtestsrv"), "-dnsserver", f"{LOOPBACK}:{dns_port}",
                "-management", f"{LOOPBACK}:{dns_admin}", "-defaultIPv4", LOOPBACK, "-defaultIPv6", "",
                "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""], "dns.log")
        launch([str(tools / "pebble"), "-config", str(root / "pebble.json"),
                "-dnsserver", f"{LOOPBACK}:{dns_port}"], "ca.log")
        def local_get(url):
            with urllib.request.urlopen(url, context=trust, timeout=1) as response:
                return response.read()
        wait(lambda: local_get(directory), "Pebble's TLS directory")
        ca_root = local_get(f"https://{LOOPBACK}:{ca_admin}/roots/0").decode()
        issuing_trust = ssl.create_default_context(cadata=ca_root)
        result = subprocess.run([binary, "-t", "-c", str(path)], cwd=root, env=env,
                                capture_output=True, timeout=10)
        assert result.returncode == 0, result.stderr.decode()
        assert not (root / "state").exists()
        master = launch([binary, "-m", "master", "-c", str(path)], "master.log")
        daemon_pid = None

        def serials():
            if daemon_pid is None:
                assert master.poll() is None, "managed server stopped before TLS verification"
            else:
                os.kill(daemon_pid, 0)
            return tuple(request_site(tls_port, host, issuing_trust) for host in HOSTS)
        initial = wait(serials, "two validated SNI identities after cold issuance", 65)
        assert len(set(initial)) == 2
        print(f"Issued two distinct locally verified SNI certificates: {initial}; no OCSP URI", flush=True)
        def changed(previous):
            current = serials()
            return current if all(a != b for a, b in zip(previous, current)) else None
        renewed = wait(lambda: changed(initial), "automatic renewal for both hosts", 80)
        assert all(len(fwd.seen[name]) >= 2 for name in HOSTS), [len(v) for v in fwd.seen.values()]
        private_keys = list((root / "state").rglob("*.key"))
        assert private_keys and all(key.stat().st_mode & 0o077 == 0 for key in private_keys)
        print(f"Renewed both certificates: {renewed}; HTTP-01 token counts "
              f"{ {host: len(fwd.seen[host]) for host in HOSTS} }", flush=True)
        if fail_test:
            fwd.deny = True
            assert fwd.denied.wait(55), "expected a real failed validation attempt"
            assert serials() == renewed
            fwd.deny = False
            stop(master)
            subprocess.run([binary, "-m", "daemon", "-c", str(path)], cwd=root, env=env,
                           stdout=subprocess.DEVNULL, check=True, timeout=30)
            lease = root / "site.pid"
            daemon_pid = int(lease.read_text())
            stack.callback(stop_daemon, daemon_pid, lease)
            recovered = wait(lambda: changed(renewed), "new valid set after retry on restart", 55)
            assert all(a != b for a, b in zip(recovered, renewed))
            print("Denied validation preserved the previous valid identities; "
                  f"cached daemon restart and retry renewed both: {recovered}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--tools", required=True, type=Path)
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--issuance-and-renewal-only", action="store_true")
    args = parser.parse_args()
    with contextlib.ExitStack() as stack:
        path = args.work_dir or Path(stack.enter_context(tempfile.TemporaryDirectory()))
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if any(path.iterdir()) or path.stat().st_mode & 0o077:
            raise ValueError("the fixture work directory must be empty and private (0700)")
        run(args.binary.absolute(), args.tools.resolve(), path.resolve(), not args.issuance_and_renewal_only)


if __name__ == "__main__":
    main()
