#!/usr/bin/env python3
"""Exercise the public mixed RPK/X.509 virtual-host example over real TLS."""
import hashlib
import http.client
import os
import re
import runpy
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path


HOST = "127.0.0.1"
TLS_PORT = 8443
RESERVED_PORTS = (("0.0.0.0", 18080), ("0.0.0.0", TLS_PORT), (HOST, 8082))
HTTP_REQUEST = (
    b"GET /health HTTP/1.1\r\n"
    b"Host: web.silly.test\r\n"
    b"Connection: close\r\n\r\n"
)


def fail(message, result=None):
    if result is not None:
        detail = (result.stdout + result.stderr).decode("utf-8", "replace")
        message = f"{message}\n{detail[-3000:]}"
    raise AssertionError(message)


def ensure_ports_free():
    sockets = []
    try:
        for address, port in RESERVED_PORTS:
            probe = socket.socket()
            sockets.append(probe)
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind((address, port))
    except OSError as error:
        fail(f"public example port {address}:{port} is unavailable: {error}")
    finally:
        for probe in sockets:
            probe.close()


def server_log_tail(log_path):
    with open(log_path, "rb") as log:
        log.seek(0, os.SEEK_END)
        log.seek(max(0, log.tell() - 3000))
        return log.read(3000).decode("utf-8", "replace")


def wait_ready(process, log_path):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            fail(f"public example exited before listening (status {process.returncode})\n"
                 f"{server_log_tail(log_path)}")
        probe = http.client.HTTPConnection(HOST, 8082, timeout=0.25)
        try:
            probe.request("GET", "/health",
                          headers={"Host": "admin.silly.test", "Connection": "close"})
            response = probe.getresponse()
            if response.status == 200 and response.read(512) == b"admin-health|listener=2\n":
                return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            probe.close()
        time.sleep(0.05)
    fail(f"public example admin endpoint did not become ready\n{server_log_tail(log_path)}")


def stop_server(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def start_server(binary, raw_key, web, default_index, log_path):
    ensure_ports_free()
    log = open(log_path, "wb")
    process = subprocess.Popen(
        [binary, "mixed", raw_key, web[0], web[1], str(default_index)],
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        wait_ready(process, log_path)
    except BaseException:
        stop_server(process)
        log.close()
        raise
    return process, log


def run_client(openssl, args, request=HTTP_REQUEST):
    return subprocess.run(
        [openssl, "s_client", "-connect", f"{HOST}:{TLS_PORT}", "-verify_return_error",
         "-showcerts", "-ign_eof", "-alpn", "http/1.1", *args],
        input=request,
        capture_output=True,
        timeout=15,
    )


def require_success(result, label):
    if result.returncode != 0:
        fail(f"{label} failed with status {result.returncode}", result)
    output = (result.stdout + result.stderr).decode("utf-8", "replace")
    if "web-health|listener=1|scope=2" not in output:
        fail(f"{label} did not reach web scope with crossed HTTP Host", result)
    if "ALPN protocol: http/1.1" not in output:
        fail(f"{label} did not negotiate HTTP/1.1 ALPN", result)
    return output


def require_alert(result, label, descriptions):
    output = (result.stdout + result.stderr).decode("utf-8", "replace")
    lower = output.lower()
    local_errors = ("can't use ", "use -help", "unknown option", "connection refused",
                    "no route to host", "name or service not known", "bio_connect")
    if any(marker in lower for marker in local_errors):
        fail(f"{label} failed before TLS reached the server", result)
    if result.returncode == 0 or not any(marker in lower for marker in descriptions):
        fail(f"{label} did not produce the expected peer TLS rejection", result)
    if "http/1.1 200" in lower or "web-health|listener=1|scope=2" in output:
        fail(f"{label} accepted application data", result)
    return output


def pem_fingerprints(output):
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", output, re.S
    )
    return tuple(
        hashlib.sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest() for block in blocks
    )


def run_mixed_cases(binary, openssl, ca_cert, web, raw_key, pin, log_path):
    process, log = start_server(binary, raw_key, web, -1, log_path)
    try:
        for version in ("-tls1_2", "-tls1_3"):
            api_args = [
                "-servername", "api.silly.test", "-enable_server_rpk", version,
                "-dane_tlsa_domain", "api.silly.test", "-dane_tlsa_rrdata", f"3 1 1 {pin}",
            ]
            api_output = require_success(
                run_client(openssl, api_args), f"pinned API RPK {version}"
            )
            if "DANE TLSA" not in api_output or "matched" not in api_output:
                fail(f"strict DANE SPKI pin was not reported for {version}")

            web_args = [
                "-servername", "web.silly.test", "-CAfile", ca_cert,
                "-verify_hostname", "web.silly.test", version,
            ]
            web_output = require_success(
                run_client(openssl, web_args), f"web X.509 {version}"
            )
            got_chain = pem_fingerprints(web_output)
            if got_chain != (web[2],):
                fail(f"web X.509 chain order/fingerprints differ: {got_chain!r}")

            wrong_pin_args = api_args[:-1] + ["3 1 1 " + "0" * 64]
            wrong_pin = run_client(openssl, wrong_pin_args)
            wrong_diag = require_alert(wrong_pin, f"wrong RPK pin under {version}",
                                       ("verify error:", "not match", "no match"))
            if "dane" not in wrong_diag.lower():
                fail(f"wrong RPK pin rejection lacked DANE verification evidence under {version}", wrong_pin)

            x509_only = run_client(openssl, ["-servername", "api.silly.test", version])
            require_alert(x509_only, f"X.509-only offer on RPK host under {version}",
                          ("alert handshake failure", "unsupported certificate", "alert number 40", "alert number 43"))

            mixed_offer_wrong_identity = run_client(openssl, [
                "-servername", "web.silly.test", "-enable_server_rpk", version,
                "-dane_tlsa_domain", "api.silly.test", "-dane_tlsa_rrdata", f"3 1 1 {pin}",
            ])
            wrong_identity_diag = require_alert(
                mixed_offer_wrong_identity,
                f"mixed offer with RPK pin on X.509 host under {version}",
                ("verify error:", "no match", "not match"),
            )
            if "dane" not in wrong_identity_diag.lower():
                fail(f"X.509 response was not rejected by the requested RPK DANE pin under {version}",
                     mixed_offer_wrong_identity)
            print(f"public mixed example passed RPK pin and X.509 checks for {version}")

        for label, sni in (("unknown SNI", ["-servername", "unknown.silly.test"]),
                           ("absent SNI", ["-noservername"])):



            args = [*sni, "-enable_server_rpk", "-tls1_3"]
            result = run_client(openssl, args)
            output = (result.stdout + result.stderr).decode("utf-8", "replace")
            if "Can't use -dane_tlsa_domain and -noservername" in output:
                fail(f"{label} check did not reach the TLS server", result)
            require_alert(result, f"{label} without a default",
                          ("unrecognized name", "alert number 112"))
        print("public mixed example rejected unknown and absent SNI without a default")
    except AssertionError as error:
        raise AssertionError(f"{error}\nServer log:\n{server_log_tail(log_path)}") from error
    finally:
        stop_server(process)
        log.close()


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: public_virtual_hosts_rpk_test.py EXAMPLE_REPO OPENSSL_CLI")
    repo = Path(sys.argv[1]).resolve()
    openssl = sys.argv[2]
    resolved_openssl = shutil.which(openssl) if os.path.sep not in openssl else openssl
    if not resolved_openssl:
        raise SystemExit(f"configured OpenSSL CLI not found: {openssl}")
    openssl = str(Path(resolved_openssl).resolve())
    os.environ["PATH"] = str(Path(openssl).parent) + os.pathsep + os.environ.get("PATH", "")
    example = repo / "examples/virtual_hosts.goose"
    fixture = Path(__file__).with_name("virtual_hosts_test.py")
    if not example.is_file():
        raise SystemExit(f"public example source not found: {example}")

    help_result = subprocess.run(
        [openssl, "s_client", "-help"], capture_output=True, timeout=10
    )
    help_text = (help_result.stdout + help_result.stderr).decode("utf-8", "replace")
    if "-enable_server_rpk" not in help_text:
        raise SystemExit(
            f"configured OpenSSL CLI lacks RFC 7250 s_client API: {openssl}; "
            "select an RPK-capable provider"
        )

    helpers = runpy.run_path(str(fixture))
    with tempfile.TemporaryDirectory(prefix="silly-public-mixed-") as temp:
        build = os.path.join(temp, "virtual-hosts")
        subprocess.run(
            ["goose", "build", "examples/virtual_hosts.goose", "--offline", "-O2", "-o", build],
            cwd=repo,
            check=True,
            timeout=120,
        )
        ca_cert, _, web = helpers["make_ca_and_leaves"](temp)
        raw_key = os.path.join(temp, "raw.key")
        subprocess.run(
            [openssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-out", raw_key],
            check=True,
            capture_output=True,
            timeout=10,
        )
        spki = subprocess.run(
            [openssl, "pkey", "-in", raw_key, "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout
        pin = hashlib.sha256(spki).hexdigest()
        run_mixed_cases(build, openssl, ca_cert, web, raw_key, pin,
                        os.path.join(temp, "no-default-server.log"))


if __name__ == "__main__":
    main()
