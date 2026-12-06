"""Verify demand-driven upload, pipeline preservation and single-owner wake."""
from contextlib import contextmanager
import http.client
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys

binary, directory = sys.argv[1:]
certs = Path(directory)
context = ssl.create_default_context(cafile=str(certs / "ca.pem"))
context.set_alpn_protocols(["http/1.1"])


@contextmanager
def serve(retry=False):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.setblocking(False)
        reader, writer = socket.socketpair()
        with reader, writer, subprocess.Popen(
            [binary, certs / "server.pem", certs / "server.key", str(listener.fileno()), str(reader.fileno())],
            pass_fds=(listener.fileno(), reader.fileno()),
            env={**os.environ, **({"SILLY_TEST_DUPLEX_RETRY": "1"} if retry else {})}
        ) as process:
            with context.wrap_socket(socket.create_connection(listener.getsockname(), timeout=5),
                                     server_hostname="localhost") as client:
                try:
                    yield client
                finally:
                    writer.sendall(b"s")
                    try:
                        assert process.wait(timeout=5) == 0
                    except subprocess.TimeoutExpired:
                        process.kill()
                        raise


def response(client):
    result = http.client.HTTPResponse(client)
    result.begin()
    assert result.status == 200
    return result


body = bytes(range(251)) * 3
with serve() as client:
    for chunked in (False, True):
        header = b"POST /upload HTTP/1.1\r\nHost: localhost\r\n"
        if chunked:
            framing = b"Transfer-Encoding: chunked\r\n\r\n"
            content = b"".join(b"fb\r\n" + body[i:i + 251] + b"\r\n" for i in range(0, len(body), 251)) + b"0\r\n\r\n"
        else:
            framing = b"Content-Length: 753\r\n\r\n"
            content = body
        client.sendall(header + framing + content + b"GET /download HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert response(client).read() == body
        assert response(client).read() == b"download\n"

with serve(retry=True) as client:
    client.sendall(b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nhello")
    echo = response(client)
    client.sendall(b"world")
    assert echo.read() == b"helloworld"

with serve() as client:
    client.sendall(b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 753\r\n\r\nhello")
    assert response(client).read(5) == b"hello"

with serve() as client:
    client.sendall(b"GET /waiting HTTP/1.1\r\nHost: localhost\r\n\r\n")
    waiting = response(client)
    assert waiting.read(len(b"event: tick\ndata: ready\n\n")) == b"event: tick\ndata: ready\n\n"
    client.settimeout(0.1)
    try:
        extra = waiting.read(1)
    except socket.timeout:
        pass
    else:
        raise AssertionError(f"waiting producer woke before its timer: {extra!r}")
with serve() as client:
    address = client.getpeername()
    truncated = context.wrap_socket(socket.create_connection(address, timeout=5), server_hostname="localhost")
    truncated.sendall(b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 753\r\n\r\nhello")
    assert response(truncated).read(5) == b"hello"
    socket.socket(fileno=truncated.detach()).close()
    client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert b"<form" in response(client).read()

print("verified fixed and chunked duplex TLS, follow-on requests and wake cancellation")
