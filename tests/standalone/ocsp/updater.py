"""Public standalone updater service with an ordinary local OpenSSL CA."""
import os
import http.server
import ssl
import threading
from pathlib import Path
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time

OPENSSL = os.environ.get("OPENSSL", "openssl")


def run(*args, **kwargs):
    return subprocess.run([OPENSSL, *map(str, args)], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def ca_fixture(base, aia_port, name="localhost", scheme="http", responder_host="127.0.0.1"):
    base.mkdir(exist_ok=True)
    ca = base / "ca.pem"
    key = base / "ca.key"
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
        "-out", ca, "-subj", "/CN=Silly OCSP development CA", "-days", "2",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign,digitalSignature")
    (base / "index.txt").touch()
    (base / "serial").write_text("01\n")
    (base / "newcerts").mkdir()
    config = base / "ca.cnf"
    config.write_text(f"""[ca]
default_ca=local
[local]
database={base / 'index.txt'}
new_certs_dir={base / 'newcerts'}
certificate={ca}
private_key={key}
serial={base / 'serial'}
default_md=sha256
default_days=1
policy=policy
x509_extensions=leaf
[policy]
commonName=supplied
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:{name}
authorityInfoAccess=OCSP;URI:{scheme}://{responder_host}:{aia_port}/
""")
    leaf, leaf_key = base / "leaf.pem", base / "leaf.key"
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", leaf_key,
        "-out", base / "leaf.csr", "-subj", f"/CN={name}")
    run("ca", "-batch", "-config", config, "-notext", "-in", base / "leaf.csr", "-out", leaf)
    chain = base / "chain.pem"
    chain.write_bytes(leaf.read_bytes() + ca.read_bytes())
    response = base / "response.der"
    run("ocsp", "-index", base / "index.txt", "-rsigner", ca, "-rkey", key,
        "-CA", ca, "-issuer", ca, "-cert", leaf, "-respout", response,
        "-ndays", "1", "-no_nonce")
    verified = run("ocsp", "-respin", response, "-issuer", ca, "-cert", leaf,
                   "-CAfile", ca)
    assert b": good" in verified.stdout
    return chain, leaf_key, ca, response


def fresh_response(base, response):
    ca = base / "ca.pem"
    staged = response.with_suffix(".pending")
    run("ocsp", "-index", base / "index.txt", "-rsigner", ca, "-rkey", base / "ca.key",
        "-CA", ca, "-issuer", ca, "-cert", base / "leaf.pem", "-respout", staged,
        "-ndays", "1", "-no_nonce")
    staged.replace(response)


def alive_pid(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def await_call(path, prior, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = path.read_text().splitlines() if path.exists() else []
        if len(rows) > prior:
            return int(rows[-1])
        time.sleep(.025)
    raise AssertionError("updater process did not enter the fixture")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


def observe(server_port, ca, version, name="localhost", request=True):
    status_args = ["-status"] if request else []
    proc = subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{server_port}",
                           "-servername", name, "-verify_hostname", name,
                           "-verify_return_error", "-CAfile", str(ca), *status_args, "-ign_eof", version],
                          input=f"GET /index.html HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert b"Verify return code: 0 (ok)" in proc.stdout
    assert b"HTTP/1.1 200" in proc.stdout, proc.stdout[-2048:]
    return b"Cert Status: good" in proc.stdout


def await_observation(server_port, ca, wanted, timeout=12, name="localhost"):
    limit = time.monotonic() + timeout
    while time.monotonic() < limit:
        try:
            if observe(server_port, ca, "-tls1_2", name) == wanted:
                return
        except (AssertionError, subprocess.TimeoutExpired):
            pass
        time.sleep(0.1)
    raise AssertionError(f"OCSP staple did not reach {wanted}")


def write_config(path, server_port, chain, key, public, custom=None, interval=1, failures=1):
    command = f"    ocsp-update-cmd: {custom}\n" if custom else ""
    path.write_text(f"""num-ocsp-updaters: 1
listen:
  host: 127.0.0.1
  port: {server_port}
  ssl:
    certificate-file: {chain}
    key-file: {key}
    ocsp-update-interval: {interval}
    ocsp-max-failures: {failures}
{command}hosts:
  localhost:
    paths:
      /: {{file.dir: {public}}}
""")


def serve(binary, config, master, log, env=None):
    args = [binary, "-c", str(config)]
    if master:
        args.extend(["-m", "master"])
    return subprocess.Popen(args, stdout=log, stderr=log, env=env)


def https_test(binary, base, server_port, public, config, log):
    responder_port = port()
    chain, key, ca, response = ca_fixture(base / "https-ca", responder_port,
                                          scheme="https", responder_host="localhost")

    class Responder(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            assert 0 < length <= 65536
            assert self.headers.get_content_type() == "application/ocsp-request"
            self.rfile.read(length)
            data = response.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/ocsp-response")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    responder = http.server.HTTPServer(("127.0.0.1", responder_port), Responder)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain, key)
    responder.socket = context.wrap_socket(responder.socket, server_side=True)
    thread = threading.Thread(target=responder.serve_forever, daemon=True)
    thread.start()
    write_config(config, server_port, chain, key, public)
    env = dict(os.environ, SSL_CERT_FILE=str(ca))
    worker = serve(binary, config, False, log, env=env)
    try:
        await_observation(server_port, ca, True)
    finally:
        stop(worker)
        responder.shutdown()
        responder.server_close()
        thread.join()
    print("OCSP built-in HTTPS responder: authenticated local TLS and verified status")


def run_test(binary, base):
    responder_port, server_port = port(), port()
    chain, key, ca, response = ca_fixture(base / "ca", responder_port)
    public = base / "public"
    public.mkdir()
    (public / "index.html").write_text("OCSP fixture\n")
    config = base / "site.yaml"
    helper = base / "fetch-status"
    mode = base / "mode"
    log_path = base / "updater.log"
    called = base / "called"
    received = base / "public-input.pem"
    helper.write_text(f"""#!/bin/sh
set -eu
[ "$#" -eq 0 ]
cat > {received}
printf '%s\n' "$$" >> {called}
case "$(cat {mode})" in
  temporary) exit 75 ;;
  permanent) exit 1 ;;
  blocked) sleep 60 ;;
  oversized) head -c 65537 /dev/zero ;;
  *) cat {response} ;;
esac
""")
    helper.chmod(0o755)
    mode.write_text("good")
    write_config(config, server_port, chain, key, public, helper)
    for args in (["-t"], ["-t", "--check-bind"]):
        result = subprocess.run([binary, *args, "-c", str(config)], capture_output=True)
        assert result.returncode == 0, (result.stdout, result.stderr)
    assert not called.exists()
    with log_path.open("wb") as log:
        worker = serve(binary, config, False, log)
        try:
            await_observation(server_port, ca, True)
            assert observe(server_port, ca, "-tls1_3")
            for version in ("1.2", "1.3"):
                subprocess.run([sys.executable, str(Path(__file__).with_name("wire.py")), "127.0.0.1",
                    str(server_port), "localhost", str(ca), str(base / "ca/leaf.pem"), str(ca), str(response),
                    "--openssl", shutil.which(OPENSSL), "--tls", version], check=True, timeout=20)
            assert received.read_bytes() == chain.read_bytes()
            prior_calls = len(called.read_text().splitlines())
            mode.write_text("temporary")
            await_call(called, prior_calls)
            time.sleep(.15)
            assert observe(server_port, ca, "-tls1_2")
            await_observation(server_port, ca, False)
            fresh_response(base / "ca", response)
            mode.write_text("good")
            await_observation(server_port, ca, True)
            mode.write_text("oversized")
            await_observation(server_port, ca, False)
            fresh_response(base / "ca", response)
            mode.write_text("good")
            await_observation(server_port, ca, True)
            mode.write_text("permanent")
            await_observation(server_port, ca, False)
            mode.write_text("good")
            permanently_stopped = called.read_bytes()
            time.sleep(2)
            assert not observe(server_port, ca, "-tls1_2")
            assert called.read_bytes() == permanently_stopped
        finally:
            stop(worker)
    mode.write_text("good")
    with log_path.open("ab") as log:
        master = serve(binary, config, True, log)
        try:
            await_observation(server_port, ca, True)
            prior_calls = len(called.read_text().splitlines())
            mode.write_text("blocked")
            old_job = await_call(called, prior_calls)
            assert alive_pid(old_job)
            blocked_calls = called.read_bytes()
            for version in ("-tls1_2", "-tls1_3"):
                assert not observe(server_port, ca, version, request=False)
                assert observe(server_port, ca, version)
            assert alive_pid(old_job)
            assert called.read_bytes() == blocked_calls
            write_config(config, server_port, chain, base / "missing.key", public, helper)
            master.send_signal(signal.SIGHUP)
            time.sleep(1)
            assert observe(server_port, ca, "-tls1_2")
            assert alive_pid(old_job)
            write_config(config, server_port, chain, key, public, helper)
            prior_calls = len(called.read_text().splitlines())
            master.send_signal(signal.SIGHUP)
            new_job = await_call(called, prior_calls)
            assert alive_pid(new_job)
            assert not alive_pid(old_job), (old_job, new_job)
            assert observe(server_port, ca, "-tls1_2")
            assert observe(server_port, ca, "-tls1_3")
            replacement_chain, replacement_key, replacement_ca, _ = ca_fixture(
                base / "replacement", responder_port)
            write_config(config, server_port, replacement_chain, replacement_key, public, helper)
            master.send_signal(signal.SIGHUP)
            await_observation(server_port, replacement_ca, False)
            assert not alive_pid(new_job)
            print("OCSP managed gate: old blocked child reaped before replacement; unchanged status retained")
        finally:
            stop(master)
    write_config(config, server_port, chain, key, public, helper, interval=0)
    before = called.read_bytes()
    with log_path.open("ab") as log:
        for master_mode in (False, True):
            worker = serve(binary, config, master_mode, log)
            try:
                await_observation(server_port, ca, False)
                assert not observe(server_port, ca, "-tls1_3")
                time.sleep(1.2)
                assert called.read_bytes() == before
            finally:
                stop(worker)
    mode.write_text("good")
    write_config(config, server_port, chain, key, public, helper)
    pid_path = base / "daemon.pid"
    daemon_log = base / "daemon.log"
    with config.open("a") as output:
        output.write(f"pid-file: {pid_path}\nerror-log: {daemon_log}\n")
    launched = subprocess.run([binary, "-m", "daemon", "-c", str(config)],
                               capture_output=True, timeout=20)
    assert launched.returncode == 0, launched.stderr
    daemon_pid = int(pid_path.read_text())
    try:
        await_observation(server_port, ca, True)
    finally:
        os.kill(daemon_pid, signal.SIGTERM)
        deadline = time.monotonic() + 12
        while pid_path.exists() and time.monotonic() < deadline:
            time.sleep(.1)
        assert not pid_path.exists()
    with log_path.open("ab") as log:
        responder = subprocess.Popen([OPENSSL, "ocsp", "-index", str(base / "ca/index.txt"),
            "-port", str(responder_port), "-rsigner", str(ca), "-rkey", str(base / "ca/ca.key"),
            "-CA", str(ca), "-nmin", "10"], stdout=log, stderr=log)
        write_config(config, server_port, chain, key, public)
        worker = serve(binary, config, False, log)
        try:
            await_observation(server_port, ca, True)
        finally:
            stop(worker)
            stop(responder)
    with log_path.open("ab") as log:
        https_test(binary, base, server_port, public, config, log)
    print("OCSP custom/default updater, TLS 1.2/1.3, offline checks, failure/recovery and reload passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="silly-ocsp-", dir="/tmp") as temp:
        base = Path(temp)
        try:
            run_test(os.path.abspath(sys.argv[1]), base)
        except Exception:
            if (base / "updater.log").exists():
                print((base / "updater.log").read_text(errors="replace"), file=sys.stderr)
            raise
