"""Run the composed application with a verifying client, a stalled TLS peer and a
pinned policy route.

The fixture owns no listener: this harness supplies a nonblocking loopback
listener and a wake socket, so the fixture only accepts on a descriptor it was
given. The pinned cases use the independent C client because the Python binding
of this platform negotiates TLS 1.2 only; it verifies the fixture CA and the
`localhost` hostname on every positive handshake.
"""
import http.client
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys

binary, fixture, policy_client = sys.argv[1:]
certs = Path(fixture)
context = ssl.create_default_context(cafile=str(certs / "ca.pem"))
context.set_alpn_protocols(["h2", "http/1.1"])

PINNED = ["--min", "1.3", "--max", "1.3", "--suites", "TLS_AES_128_GCM_SHA256",
          "--groups", "X25519", "--path", "/"]
# One coordinate differs from PINNED in each rejection: the version, the offered
# suite, or the offered group. The pinned context can only answer with the alert
# the changed coordinate provokes, so each case pins its reason: a dead socket or
# a certificate defect is not a refusal for the coordinate under test.
REJECTED = [
    ("version", "fail tlsv1 alert protocol version",
     ["--min", "1.2", "--max", "1.2", "--ciphers",
      "ECDHE-RSA-AES128-GCM-SHA256", "--groups", "X25519", "--path", "/"]),
    ("suite", "fail ssl/tls alert handshake failure",
     ["--min", "1.3", "--max", "1.3", "--suites", "TLS_AES_256_GCM_SHA384",
      "--groups", "X25519", "--path", "/"]),
    ("group", "fail ssl/tls alert handshake failure",
     ["--min", "1.3", "--max", "1.3", "--suites", "TLS_AES_128_GCM_SHA256",
      "--groups", "secp256r1", "--path", "/"]),
]
# The same three changed offers against the default policy, so "one coordinate
# changed" is shown to be acceptable on its own rather than assumed: the pinned
# context, not the client, is what refuses them.
ACCEPTED_BY_DEFAULT = [
    ("version", "ok TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 x25519",
     ["--min", "1.2", "--max", "1.2", "--ciphers",
      "ECDHE-RSA-AES128-GCM-SHA256", "--groups", "X25519", "--path", "/"]),
    ("suite", "ok TLSv1.3 TLS_AES_256_GCM_SHA384 x25519",
     ["--min", "1.3", "--max", "1.3", "--suites", "TLS_AES_256_GCM_SHA384",
      "--groups", "X25519", "--path", "/"]),
    ("group", "ok TLSv1.3 TLS_AES_128_GCM_SHA256 secp256r1",
     ["--min", "1.3", "--max", "1.3", "--suites", "TLS_AES_128_GCM_SHA256",
      "--groups", "secp256r1", "--path", "/"]),
]


class Fixture:
    """A running fixture on a harness-owned listener, stopped by its wake byte."""

    def __init__(self, *mode):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.setblocking(False)
        self.address = self.listener.getsockname()
        self.reader, self.writer = socket.socketpair()
        self.process = subprocess.Popen(
            [binary, certs / "server.pem", certs / "server.key",
             str(self.listener.fileno()), str(self.reader.fileno()), *mode],
            pass_fds=(self.listener.fileno(), self.reader.fileno()),
            stdout=subprocess.PIPE, text=True)
        self.output = None
        self.head = ""

    def __enter__(self):
        return self

    def __exit__(self, *reason):
        self.listener.close()
        self.reader.close()
        self.writer.close()
        return False

    def stop(self):
        """Wake the fixture and return its exit status and standard output.

        The stream is drained through the same buffered reader the capability
        probe used, so a line it read ahead is not lost.
        """
        try:
            self.writer.sendall(b"s")
        except BrokenPipeError:
            pass
        try:
            status = self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            raise
        self.output = self.process.stdout.read()
        return status, self.head + self.output

    def client(self, *flags):
        """Run the independent C client against the running fixture."""
        result = subprocess.run(
            [policy_client, str(self.address[1]), "localhost", str(certs / "ca.pem"), *flags],
            capture_output=True, text=True, timeout=20)
        return result.returncode, result.stdout


def default_mode():
    """The default application route, verified over one TLS session, with a peer
    whose handshake never completes."""
    with Fixture() as app:
        with socket.create_connection(app.address, timeout=5) as stalled:
            stalled.sendall(b"\x16\x03")
            with context.wrap_socket(socket.create_connection(app.address, timeout=5),
                                     server_hostname="localhost") as client:
                assert client.selected_alpn_protocol() == "http/1.1"
                for path, body in [
                    ("/", b'<h1>Hello </h1><form action="/form" method="post"><input name="name"></form>'),
                    ("/download", b"download\n"),
                ]:
                    client.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                    response = http.client.HTTPResponse(client)
                    response.begin()
                    assert response.status == 200 and response.read() == body, path
                assert not select.select([stalled], [], [], 0)[0], \
                    "handshake expired before responses finished"
                assert stalled.recv(1) == b"", "stalled peer did not expire"
        return app.stop()


def first_line(app, timeout=10):
    """Read the fixture's first output line, or None when it stays silent."""
    ready, _, _ = select.select([app.process.stdout], [], [], timeout)
    if not ready:
        return None
    app.head = app.process.stdout.readline()
    return app.head


def pinned_mode():
    """Serve the pinned TLS 1.3 suite and group, refuse three one-coordinate
    clients, and answer the same route after every refusal.

    A provider build without TLS 1.3 cannot serve a TLS 1.3-only context at all.
    The fixture probes the bare bounds first and reports `policy unsupported` for
    such a build, so the run reports the skip instead of mistaking it for a defect
    in the pinned tuple; any other refusal is a hard failure.
    """
    with Fixture("policy") as app:
        line = first_line(app)
        if line is None:
            raise AssertionError("fixture stayed silent after preparing a policy")
        if line.startswith("policy unsupported"):
            # A version diagnostic is the only answer that means the build has no
            # TLS 1.3; a credential or internal failure is a real defect, so it is
            # reported as `policy-error` and fails this run.
            status, output = app.stop()
            assert line.strip() == "policy unsupported 2 -1", line
            assert "policy not served" in output.splitlines(), output
            assert status == 1, (status, output)
            return False, output
        if line.startswith("policy-error"):
            status, output = app.stop()
            raise AssertionError(
                "pinned policy rejected on a capable provider: " + output.strip())
        assert line.strip() == "policy accepted", line
        status, output = app.client(*PINNED)
        lines = output.splitlines()
        assert status == 0, output
        assert lines[0] == "ok TLSv1.3 TLS_AES_128_GCM_SHA256 x25519", lines[0]
        assert "status 200" in lines, output
        assert '<h1>Hello </h1>' in output, output
        print("pinned offer 1 accepted " + lines[0])
        for label, reason, flags in REJECTED:
            status, output = app.client(*flags)
            assert status != 0, (label, output)
            assert output.splitlines()[:1] == [reason], (label, output)
            print(f"pinned offer {label} refused {reason}")
            status, output = app.client(*PINNED)
            assert status == 0 and "status 200" in output, (label, output)
        status, output = app.stop()
        assert status == 0, (status, output)
        assert "policy accepted" in output.splitlines(), output
        return True, output


def coordinate_controls():
    """The three changed offers against the default policy, each accepted over the
    same route, so the pinned refusals are attributable to the pinned context and
    not to a client that could never be acceptable."""
    with Fixture() as app:
        for label, expected, flags in ACCEPTED_BY_DEFAULT:
            status, output = app.client(*flags)
            lines = output.splitlines()
            assert status == 0, (label, output)
            assert lines[:1] == [expected], (label, output)
            assert "status 200" in lines, (label, output)
            print(f"default offer {label} accepted {expected}")
        status, output = app.stop()
        assert status == 0, (status, output)


def rejected_mode():
    """An inadmissible policy is reported and the fixture exits without serving.

    Both stdout lines are printed by the fixture itself, so they cannot prove the
    listener was never used. The harness therefore queues a connection on its own
    listener before starting the fixture and sends a complete, bogus TLS record on
    it: a fixture that accepts answers or closes, and one that rejects before
    serving leaves the connection queued and silent.
    """
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        with socket.create_connection(listener.getsockname(), timeout=5) as probe:
            probe.sendall(b"\x16\x03\x01\x00\x2f" + b"\x00" * 0x2f)
            reader, writer = socket.socketpair()
            with reader, writer:
                result = subprocess.run(
                    [binary, certs / "server.pem", certs / "server.key",
                     str(listener.fileno()), str(reader.fileno()), "reject"],
                    pass_fds=(listener.fileno(), reader.fileno()),
                    capture_output=True, text=True, timeout=20)
            readable, _, _ = select.select([probe], [], [], 0.5)
            assert not readable, "fixture served a queued connection although it reported no policy"
    assert result.returncode == 1, (result.returncode, result.stdout)
    assert "policy-error 2 -1" in result.stdout.splitlines(), result.stdout
    assert "policy not served" in result.stdout.splitlines(), result.stdout
    return result.returncode, result.stdout


status, output = default_mode()
assert status == 0, (status, output)
print("verified reference page and download over one session during stalled handshake")

pinned, output = pinned_mode()
if pinned:
    print("pinned tls1.3 suite and group served and the route answered; "
          "disjoint version, suite and group refused")
else:
    print("provider cannot serve a TLS 1.3-only context; "
          "pinned handshake cases skipped")

if pinned:
    coordinate_controls()
    print("default policy accepted the changed version, suite and group offers")

status, output = rejected_mode()
print("invalid policy reported version field 2 index -1 and exited without serving")
