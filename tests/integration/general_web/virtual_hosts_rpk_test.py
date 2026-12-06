"""Routed mixed RPK/X.509 production handshake checks on one runtime listener."""
import os
import subprocess
import sys
import time


def run(command, data=b"", timeout=10):
    return subprocess.run(command, input=data, capture_output=True, timeout=timeout)


def wait_for_exit_or_port(process, port):
    until = time.monotonic() + 5
    while True:
        if process.poll() is not None:
            return process.returncode
        try:
            with __import__("socket").create_connection(("127.0.0.1", port), timeout=0.2):
                return None
        except OSError:
            if time.monotonic() >= until:
                raise AssertionError("RPK fixture did not open its HTTPS listener")
            time.sleep(0.05)


def stop(process):
    process.terminate()
    process.wait(timeout=5)


def require_tls_rejection(result, label, expected):
    output = (result.stdout + result.stderr).decode("utf-8", "replace")
    lower = output.lower()
    local_errors = ("can't use ", "use -help", "unknown option", "connection refused",
                    "no route to host", "name or service not known", "bio_connect")
    assert not any(marker in lower for marker in local_errors), (label, output)
    assert result.returncode != 0, (label, output)
    assert any(marker in lower for marker in expected), (label, output)
    assert b"HTTP/1.1 200" not in result.stdout, (label, output)


def main(binary, cert_dir, openssl):
    help_result = run([openssl, "s_client", "-help"])
    if b"-enable_server_rpk" not in help_result.stdout + help_result.stderr:
        print("RPK integration skipped: client OpenSSL has no RPK option")
        return

    key = os.path.join(cert_dir, "rpk.key")
    pub = os.path.join(cert_dir, "rpk.pub")
    ca = os.path.join(cert_dir, "ca.pem")
    web_cert = os.path.join(cert_dir, "web.pem")
    web_key = os.path.join(cert_dir, "web.key")
    pin = run([openssl, "pkey", "-in", key, "-pubout", "-outform", "DER"], timeout=5)
    assert pin.returncode == 0, pin.stderr.decode(errors="replace")
    import hashlib
    pin_hex = hashlib.sha256(pin.stdout).hexdigest()
    assert run([openssl, "pkey", "-in", key, "-pubout", "-out", pub], timeout=5).returncode == 0

    def start(default_arg):
        http_port = 0
        https_port = 0
        admin_port = 0
        # Pick available ports without leaving the sockets open while starting Silly.
        import socket
        allocated = []
        for _ in range(3):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                allocated.append(sock.getsockname()[1])
        http_port, https_port, admin_port = allocated
        args = [binary, "rpk", str(http_port), str(https_port), str(admin_port), key, web_cert, web_key]
        if default_arg is not None:
            args.append(default_arg)
        process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        status = wait_for_exit_or_port(process, https_port)
        if status is not None:
            if status == 77:
                print("RPK integration skipped: linked provider has no RPK support")
                return None, https_port
            details = process.stderr.read().decode("utf-8", "replace") if process.stderr else ""
            raise AssertionError(f"RPK fixture exited during startup: {status}\n{details}")
        return process, https_port

    def client(port, version, sni, rrdata, request):
        args = [openssl, "s_client", "-connect", f"127.0.0.1:{port}",
                "-enable_server_rpk", "-dane_tlsa_domain", "api.example.com",
                "-dane_tlsa_rrdata", rrdata, "-verify_return_error", "-quiet", version]
        if sni is None:
            args.append("-noservername")
        else:
            args.extend(["-servername", sni])
        return run(args, request.encode("ascii"), timeout=10)

    server, port = start("0")
    if server is None:
        return
    try:
        request = "GET /health HTTP/1.1\r\nHost: web.example.com\r\nConnection: close\r\n\r\n"
        for version in ("-tls1_2", "-tls1_3"):
            result = client(port, version, "api.example.com", f"3 1 1 {pin_hex}", request)
            output = result.stdout + result.stderr
            assert result.returncode == 0, output.decode(errors="replace")
            assert b"web-health|listener=1|scope=2" in output, output.decode(errors="replace")
        # The RPK default serves unknown SNI. Genuine absent RPK SNI and its
        # wrong-pin behavior are exercised by the native socketpair client.
        for sni in ("unknown.example.com",):
            result = client(port, "-tls1_3", sni, f"3 1 1 {pin_hex}", request)
            output = result.stdout + result.stderr
            assert result.returncode == 0, output.decode(errors="replace")
            assert b"web-health|listener=1|scope=2" in output, output.decode(errors="replace")
        wrong = client(port, "-tls1_3", "unknown.example.com", "3 1 1 " + "00" * 32, request)
        wrong_output = (wrong.stdout + wrong.stderr).decode("utf-8", "replace")
        require_tls_rejection(wrong, "wrong default RPK pin", ("verify error:", "no match", "not match"))
        assert "DANE" in wrong_output, wrong_output

        # The neighboring X.509 host keeps CA and hostname verification.
        ctx_client = [openssl, "s_client", "-connect", f"127.0.0.1:{port}",
                      "-servername", "web.example.com", "-verify_hostname", "web.example.com",
                      "-verifyCAfile", ca, "-verify_return_error", "-quiet", "-alpn", "http/1.1"]
        web = run(ctx_client, request.replace("Host: web.example.com", "Host: api.example.com").encode("ascii"))
        output = web.stdout + web.stderr
        assert web.returncode == 0, output.decode(errors="replace")
        assert b"api-health|listener=1|scope=1" in output, output.decode(errors="replace")

        # X.509-only offer on the raw host fails before any HTTP response.
        wrong_offer = run([openssl, "s_client", "-connect", f"127.0.0.1:{port}",
                           "-servername", "api.example.com", "-verifyCAfile", ca,
                           "-verify_return_error", "-quiet"], request.encode("ascii"))
        require_tls_rejection(wrong_offer, "X.509-only offer on RPK host",
                              ("alert handshake failure", "unsupported certificate", "alert number 40", "alert number 43"))
    finally:
        stop(server)

    # Without a configured default, genuinely absent and unknown SNI are refused.
    no_default, no_default_port = start(None)
    if no_default is None:
        return
    try:
        for sni in ("unknown.example.com",):
            result = client(no_default_port, "-tls1_3", sni, f"3 1 1 {pin_hex}", request)
            require_tls_rejection(result, "unknown SNI without default",
                                  ("unrecognized name", "alert number 112"))
        absent_x509 = run([openssl, "s_client", "-connect", f"127.0.0.1:{no_default_port}",
                           "-noservername", "-verifyCAfile", ca, "-verify_return_error", "-quiet"],
                          request.encode("ascii"))
        require_tls_rejection(absent_x509, "absent X.509 SNI without default",
                              ("unrecognized name", "alert number 112"))
    finally:
        stop(no_default)
    print("routed mixed RPK/X.509 integration passed: TLS 1.2/1.3, SNI/default, pin, hostname, Host routing")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
