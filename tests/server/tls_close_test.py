#!/usr/bin/env python3
"""Verify orderly server close and recovery after truncated TLS input."""
import socket
import ssl
import subprocess
import sys
import time

server, directory = sys.argv[1:]
with socket.socket() as reserve:
    reserve.bind(('127.0.0.1', 0))
    port = reserve.getsockname()[1]
process = subprocess.Popen([server, directory + '/server.pem', directory + '/server.key', str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
context = ssl.create_default_context(cafile=directory + '/ca.pem')
try:
    deadline = time.monotonic() + 5
    while True:
        try:
            raw = socket.create_connection(('127.0.0.1', port), timeout=1)
            break
        except OSError:
            if process.poll() is not None or time.monotonic() >= deadline:
                raise
            time.sleep(.02)
    with context.wrap_socket(raw, server_hostname='localhost', suppress_ragged_eofs=False) as client:
        client.sendall(b'GET /done HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        data = bytearray()
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
        assert data.startswith(b'HTTP/1.1 200 ') and data.endswith(b'/done'), data
    # Drop a partial body without close_notify, then ensure the owner accepts a new client.
    raw = socket.create_connection(('127.0.0.1', port), timeout=2)
    client = context.wrap_socket(raw, server_hostname='localhost')
    client.sendall(b'GET /bad HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nx')
    fd = client.detach()
    socket.socket(fileno=fd).close()
    raw = socket.create_connection(('127.0.0.1', port), timeout=2)
    with context.wrap_socket(raw, server_hostname='localhost', suppress_ragged_eofs=False) as client:
        client.sendall(b'GET /after HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        response = bytearray()
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
        assert response.endswith(b'/after'), response
    # Keep one handshake and one established idle session alive while waking owner.
    stalled = socket.create_connection(('127.0.0.1', port), timeout=2)
    idle_raw = socket.create_connection(('127.0.0.1', port), timeout=2)
    idle = context.wrap_socket(idle_raw, server_hostname='localhost')
    # The completed second request establishes progress after the truncated input.
    process.stdin.write('x')
    process.stdin.flush()
    output, errors = process.communicate(timeout=5)
    assert process.returncode == 0, (process.returncode, output, errors)
    assert output.splitlines().count('delivered') == 2, output
    assert output.splitlines().count('cancelled') == 1, output
    idle.close()
    stalled.close()
    print('orderly close, truncated transfer outcome and wake shutdown passed')
finally:
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=5)
