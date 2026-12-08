"""Real managed stream owner using a supplied listener, with H2 library support."""
import hashlib
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import time


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + struct.pack("!I", stream) + payload


def receive_exact(peer, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = peer.recv(remaining)
        assert chunk, "HTTP/2 connection ended before complete frame"
        remaining -= len(chunk)
        chunks.append(chunk)
    return b"".join(chunks)


def receive_frame(peer):
    header = receive_exact(peer, 9)
    length = int.from_bytes(header[:3], "big")
    assert length <= 16384
    return header[3], header[4], int.from_bytes(header[5:], "big") & 0x7fffffff, receive_exact(peer, length)


def update(peer, stream, amount):
    peer.sendall(frame(8, 0, stream, struct.pack("!I", amount)))


def exercise(binary):
    # Python owns a real listener for the duration of the isolated test; the
    # supplied-listener runtime consumes only the child copies.
    with tempfile.TemporaryDirectory(prefix="silly-managed-h2-") as temporary:
        cwd = pathlib.Path(temporary)
        root = cwd / "public"
        root.mkdir()
        expected = bytes(range(256)) * 65536
        (root / "body").write_bytes(expected)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(16)
            listener.setblocking(False)
            port = listener.getsockname()[1]
            (cwd / "silly.conf").write_text(
                f"listen: {{host: 127.0.0.1, port: {port}}}\n"
                "hosts: {localhost: {paths: {/: {file.dir: public}}}}\n")
            control, child = socket.socketpair()
            child.setblocking(False)
            control.settimeout(8)
            launch = """
import fcntl, os, sys
source = [fcntl.fcntl(int(fd), fcntl.F_DUPFD_CLOEXEC, 20) for fd in sys.argv[1:3]]
os.dup2(source[0], 3, inheritable=True)
os.dup2(source[1], 4, inheritable=True)
os.execv(sys.argv[3], [sys.argv[3]])
"""
            proc = subprocess.Popen([sys.executable, "-c", launch, str(child.fileno()),
                                     str(listener.fileno()), binary], cwd=cwd,
                                    pass_fds=(child.fileno(), listener.fileno()))
            child.close()
            try:
                assert control.recv(1) == b"R"
                control.sendall(b"G")
                assert control.recv(1) == b"A"
                with socket.create_connection(("127.0.0.1", port), timeout=8) as peer:
                    # HPACK indexed GET/http fields with literal /body and authority.
                    request = b"\x82\x86\x04\x05/body\x01\x09localhost"
                    peer.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
                                 frame(4, 0, 0) + frame(1, 5, 1, request))
                    digest = hashlib.sha256()
                    count = 0
                    goaway = []
                    complete = False
                    for _ in range(64):
                        kind, flags, stream, payload = receive_frame(peer)
                        if kind == 4 and not flags & 1:
                            peer.sendall(frame(4, 1, 0))
                        if kind == 0:
                            assert stream == 1 and payload
                            digest.update(payload)
                            count += len(payload)
                            assert not flags & 1
                            break
                    assert count > 0
                    control.sendall(b"P")
                    assert control.recv(1) == b"Q"
                    control.sendall(b"D")
                    update(peer, 0, count)
                    update(peer, 1, count)
                    deadline = time.monotonic() + 25
                    for _ in range(65536):
                        assert time.monotonic() < deadline, "managed H2 response deadline"
                        kind, flags, stream, payload = receive_frame(peer)
                        if kind == 7:
                            assert stream == 0 and len(payload) >= 8
                            last, error = struct.unpack("!II", payload[:8])
                            assert error == 0
                            goaway.append(last & 0x7fffffff)
                        if kind == 0:
                            assert stream == 1
                            digest.update(payload)
                            count += len(payload)
                            if flags & 1:
                                complete = True
                            elif payload:
                                update(peer, 0, len(payload))
                                update(peer, 1, len(payload))
                        if complete and len(goaway) >= 2:
                            break
                    assert complete and count == len(expected), (complete, count, goaway)
                    assert digest.digest() == hashlib.sha256(expected).digest()
                    assert goaway[:2] == [0x7fffffff, 1], goaway
                assert proc.wait(timeout=10) == 0
                print(f"managed HTTP/2: {count} bytes, SHA256 {digest.hexdigest()}, announced/final GOAWAY")
            finally:
                control.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)


if __name__ == "__main__":
    exercise(os.path.abspath(sys.argv[1]))
