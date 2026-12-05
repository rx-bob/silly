"""Run the composed application with a verifying client and a stalled TLS peer."""
import http.client
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys

binary, fixture = sys.argv[1:]
certs = Path(fixture)
context = ssl.create_default_context(cafile=str(certs / "ca.pem"))
context.set_alpn_protocols(["h2", "http/1.1"])
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.setblocking(False)
    address = listener.getsockname()
    reader, writer = socket.socketpair()
    with reader, writer, subprocess.Popen(
        [binary, certs / "server.pem", certs / "server.key", str(listener.fileno()), str(reader.fileno())],
        pass_fds=(listener.fileno(), reader.fileno())
    ) as app:
        try:
            with socket.create_connection(address, timeout=5) as stalled:
                stalled.sendall(b"\x16\x03")
                with context.wrap_socket(socket.create_connection(address, timeout=5), server_hostname="localhost") as client:
                    assert client.selected_alpn_protocol() == "http/1.1"
                    for path, body in [
                        ("/", b'<h1>Hello </h1><form action="/form" method="post"><input name="name"></form>'),
                        ("/download", b"download\n"),
                    ]:
                        client.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                        response = http.client.HTTPResponse(client)
                        response.begin()
                        assert response.status == 200 and response.read() == body, path
                    assert not select.select([stalled], [], [], 0)[0], "handshake expired before responses finished"
                    assert stalled.recv(1) == b"", "stalled peer did not expire"
        finally:
            writer.sendall(b"s")
            try:
                status = app.wait(timeout=5)
            except subprocess.TimeoutExpired:
                app.kill()
                raise
            assert status == 0, status
print("verified reference page and download over one session during stalled handshake")
