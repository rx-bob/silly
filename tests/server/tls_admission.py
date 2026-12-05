"""Exercise bounded TLS admission against the buffered HTTPS fixture."""
import http.client
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

def fragmented_handshake(context, address):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
    with socket.create_connection(address, timeout=5) as raw:
        try:
            client.do_handshake()
        except ssl.SSLWantReadError:
            pass
        hello = outgoing.read()
        assert len(hello) > 5
        raw.sendall(hello[:5])
        # Fill the other slot and observe rejection of a third handshake. This
        # synchronizes the fragment pause with admission, without a timer sleep.
        with socket.create_connection(address, timeout=5) as second:
            second.sendall(hello[:5])
            with socket.create_connection(address, timeout=5) as excess:
                try:
                    assert excess.recv(1) == b""
                except ConnectionResetError:
                    pass
            raw.sendall(hello[5:])
            while True:
                try:
                    client.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    if outgoing.pending:
                        raw.sendall(outgoing.read())
                    record = raw.recv(16384)
                    assert record
                    incoming.write(record)
            if outgoing.pending:
                raw.sendall(outgoing.read())
            assert client.selected_alpn_protocol() == "http/1.1"



def main(binary, directory):
    certs = Path(directory)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    address = ("127.0.0.1", port)
    context = ssl.create_default_context(cafile=str(certs / "ca.pem"))
    context.set_alpn_protocols(["http/1.1"])
    app = subprocess.Popen([binary, certs / "server.pem", certs / "server.key", str(port)])
    try:
        until = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection(address, timeout=1):
                    break
            except ConnectionRefusedError:
                if app.poll() is not None or time.monotonic() >= until:
                    raise
                time.sleep(0.01)
        fragmented_handshake(context, address)
        with socket.create_connection(address, timeout=5) as stalled:
            stalled.sendall(b"\x16\x03")
            with context.wrap_socket(socket.create_connection(address, timeout=5), server_hostname="localhost") as client:
                client.sendall(b"GET /live HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = http.client.HTTPResponse(client)
                response.begin()
                assert response.read() == b"/live"
            assert stalled.recv(1) == b""
    finally:
        app.terminate()
        app.wait(timeout=5)


if __name__ == "__main__":
    main(*sys.argv[1:])
