"""Run the client-auth Phase 1 gate from the repository root with OpenSSL 3 and Saul installed.

One-command gate (set `SAUL_DIR` and `SAUL_GOOSE_DIR` to the local Saul checkouts):
`check_dir="$(mktemp -d)"; export GOOSE_HOME="$check_dir/goose-home" CPATH=/opt/homebrew/opt/openssl@3/include LIBRARY_PATH=/opt/homebrew/opt/openssl@3/lib OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl PYTHON_TLS13=/opt/homebrew/bin/python3 SAUL_DIR=/Users/bob/repos/libsaul SAUL_GOOSE_DIR=/Users/bob/repos/saul.goose; goose build tests/support/goose_check/check.goose --offline -o "$check_dir/silly-check" && "$check_dir/silly-check" --group all --mode both`
The scoped TLS 1.3 phase script uses `PYTHON_TLS13`, a Homebrew Python linked to OpenSSL 3. Other existing suites keep the default `python3`. `OPENSSL` selects the local OpenSSL 3 command-line tool. The runner creates disposable local server and client PKI.
"""

import hashlib
import http.client
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'virtual_hosts'))
sys.dont_write_bytecode = True
import virtual_hosts_test


class Fixture:
    def __init__(self, binary, api, web, ca_file):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen()
        self.listener.setblocking(False)
        self.address = self.listener.getsockname()
        self.reader, self.writer = socket.socketpair()
        self.process = subprocess.Popen(
            [binary, api[0], api[1], str(self.listener.fileno()), str(self.reader.fileno()),
             'auth', ca_file, web[0], web[1]],
            pass_fds=(self.listener.fileno(), self.reader.fileno()),
            stdout=subprocess.PIPE,
            text=True,
        )

    def stop(self):
        self.writer.sendall(b's')
        status = self.process.wait(timeout=10)
        output = self.process.stdout.read()
        self.listener.close()
        self.reader.close()
        self.writer.close()
        return status, output


def open_tls(port, ca_file, hostname, version, client=None):
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = version
    context.maximum_version = version
    context.set_alpn_protocols(['http/1.1'])
    if client:
        context.load_cert_chain(client[0], client[1])
    raw = socket.create_connection(('127.0.0.1', port), timeout=5)
    return context.wrap_socket(raw, server_hostname=hostname)


def open_tls_when_ready(port, ca_file, hostname, version, client=None):
    deadline = time.monotonic() + 5
    while True:
        try:
            return open_tls(port, ca_file, hostname, version, client)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def request(tls, host, path, close=False):
    connection = 'Connection: close\r\n' if close else ''
    tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\n{connection}\r\n'.encode('ascii'))
    response = http.client.HTTPResponse(tls)
    response.begin()
    body = response.read()
    return response.status, body


def raw_response(tls, request_bytes):
    reader = virtual_hosts_test.BufferedReader(tls)
    tls.sendall(request_bytes)
    return virtual_hosts_test.read_http_response(reader)


def expect_handshake_rejection(port, server_ca, hostname, version, client):
    try:
        with open_tls(port, server_ca, hostname, version, client) as tls:
            request(tls, hostname, '/service', close=True)
    except ssl.SSLError as error:
        detail = str(error).lower()
        if version == ssl.TLSVersion.TLSv1_3:
            expected = 'certificate required' if client is None else 'unknown ca'
            if expected in detail:
                print(f'TLS 1.3 rejection alert observed: {expected}')
            else:
                assert 'unexpected eof' in detail or 'eof occurred' in detail, detail
                print(f'TLS 1.3 rejection ended without a client alert: {detail}')
        return
    except ConnectionResetError as error:
        print(f'TLS rejection reset the client connection: {error}')
        return
    raise AssertionError(f'client credentials unexpectedly accepted for {hostname}')


def release_checks(binary, directory):
    server_ca, api, web = virtual_hosts_test.make_ca_and_leaves(directory)
    client_ca_a, _, client_a, _, unrelated = virtual_hosts_test.make_client_auth_material(directory)
    server = Fixture(binary, (api[0], api[1]), (web[0], web[1]), client_ca_a)
    try:
        with open_tls(server.address[1], server_ca, 'web.service.silly.test', ssl.TLSVersion.TLSv1_2) as tls:
            assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == web[2]
            assert request(tls, 'web.service.silly.test', '/', close=False) == (200,
                b'<h1>Hello </h1><form action="/form" method="post"><input name="name"></form>')
            assert request(tls, 'web.service.silly.test', '/download', close=True) == (200, b'download\n')
        print('phase1 web certificate, hostname, repeated request and streamed body: passed')

        stall_started = time.monotonic()
        stalled = socket.create_connection(server.address, timeout=5)
        stalled.sendall(b'\x16\x03')
        with open_tls(server.address[1], server_ca, 'api.service.silly.test',
            ssl.TLSVersion.TLSv1_3, client_a) as tls:
            assert request(tls, 'api.service.silly.test', '/service', close=True)[0] == 200
        progress_elapsed = time.monotonic() - stall_started
        assert progress_elapsed < 1.0, progress_elapsed
        print(f'sibling verified request completed during stalled handshake: {progress_elapsed:.3f}s')
        closed = stalled.recv(1)
        timeout_elapsed = time.monotonic() - stall_started
        assert closed == b'' and timeout_elapsed >= 1.0, (closed, timeout_elapsed)
        stalled.close()
        print(f'stalled TLS peer timed out after {timeout_elapsed:.3f}s')

        with open_tls(server.address[1], server_ca, 'api.service.silly.test', ssl.TLSVersion.TLSv1_3,
            client_a) as tls:
            assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == api[2]
            assert request(tls, 'api.service.silly.test', '/service') == (200,
                b'<h1>Hello </h1><form action="/form" method="post"><input name="name"></form>')
            assert request(tls, 'web.service.silly.test', '/', close=True) == (200,
                b'<h1>Hello </h1><form action="/form" method="post"><input name="name"></form>')
        print('phase1 API client certificate, selected identity, and compatible keep-alive scopes: passed')

        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            expect_handshake_rejection(server.address[1], server_ca, 'api.service.silly.test',
                version, None)
            expect_handshake_rejection(server.address[1], server_ca, 'api.service.silly.test',
                version, unrelated)
        print('phase1 missing and unrelated client credentials: rejected')

        for method, path in (('GET', '/service'), ('GET', '/download'), ('OPTIONS', '/service')):
            with open_tls(server.address[1], server_ca, 'web.service.silly.test',
                ssl.TLSVersion.TLSv1_3) as tls:
                assert request(tls, 'web.service.silly.test', '/') == (200,
                    b'<h1>Hello </h1><form action="/form" method="post"><input name="name"></form>')
                tls.sendall(f'{method} {path} HTTP/1.1\r\nHost: api.service.silly.test\r\n\r\n'.encode())
                response = http.client.HTTPResponse(tls)
                response.begin()
                body = response.read()
                assert response.status == 421, (method, path, response.status, body)
        with open_tls(server.address[1], server_ca, 'web.service.silly.test',
            ssl.TLSVersion.TLSv1_3) as tls:
            assert request(tls, 'web.service.silly.test', '/') == (200,
                b'<h1>Hello </h1><form action="/form" method="post"><input name="name"></form>')
            status, _, body = raw_response(tls,
                b'POST /service HTTP/1.1\r\nHost: api.service.silly.test\r\n'
                b'Content-Length: 4\r\nExpect: 100-continue\r\n\r\n')
            assert status == 421, (status, body)
        print('phase1 public-first protected route admission: passed')

        with open_tls(server.address[1], server_ca, 'api.service.silly.test', ssl.TLSVersion.TLSv1_2,
            client_a) as tls:
            assert request(tls, 'api.service.silly.test', '/download', close=True) == (200, b'download\n')
        print('phase1 protected streamed response payload: passed')

        with open_tls(server.address[1], server_ca, 'api.service.silly.test', ssl.TLSVersion.TLSv1_3,
            client_a) as tls:
            assert request(tls, 'api.service.silly.test', '/service', close=True)[0] == 200
        status, output = server.stop()
        assert status == 0, (status, output)
        print('phase1 runtime wake cancellation and fixture teardown: passed')
    finally:
        if server.process.poll() is None:
            server.writer.sendall(b's')
            server.process.wait(timeout=10)
        server.listener.close()
        server.reader.close()
        server.writer.close()


def cancellation_check(binary, directory):
    server_ca, api, web = virtual_hosts_test.make_ca_and_leaves(directory)
    client_ca_a, _, _, _, _ = virtual_hosts_test.make_client_auth_material(directory)
    server = Fixture(binary, (api[0], api[1]), (web[0], web[1]), client_ca_a)
    try:
        with open_tls(server.address[1], server_ca, 'web.service.silly.test', ssl.TLSVersion.TLSv1_2) as tls:
            assert request(tls, 'web.service.silly.test', '/', close=True)[0] == 200
        stalled = socket.create_connection(server.address, timeout=5)
        stalled.sendall(b'\x16\x03')
        start = time.monotonic()
        status, output = server.stop()
        elapsed = time.monotonic() - start
        assert status == 0 and elapsed < 1.0, (status, elapsed, output)
        try:
            closed = stalled.recv(1) == b''
        except ConnectionResetError:
            closed = True
        assert closed
        stalled.close()
        print('phase1 explicit runtime cancellation before handshake timeout: passed')
    finally:
        if server.process.poll() is None:
            server.writer.sendall(b's')
            server.process.wait(timeout=10)
        server.listener.close()
        server.reader.close()
        server.writer.close()


def reference_app_check(binary, directory):
    server_ca, api, web = virtual_hosts_test.make_ca_and_leaves(directory)
    client_ca_a, _, client_a, _, _ = virtual_hosts_test.make_client_auth_material(directory)
    port = virtual_hosts_test.alloc_port()
    app = subprocess.Popen([binary, 'tls', str(port), web[0], web[1], api[0], api[1], client_ca_a])
    try:
        with open_tls_when_ready(port, server_ca, 'web.service.silly.test',
            ssl.TLSVersion.TLSv1_2) as tls:
            assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == web[2]
            assert request(tls, 'web.service.silly.test', '/healthz') == (200, b'ok')
            assert request(tls, 'web.service.silly.test', '/stream/reference', close=True) == (
                200, b'web-stream|id=reference')
        with open_tls(port, server_ca, 'api.service.silly.test', ssl.TLSVersion.TLSv1_3, client_a) as tls:
            assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == api[2]
            assert request(tls, 'api.service.silly.test', '/api/workspaces', close=True) == (
                200, b'authenticated-service')
        expect_handshake_rejection(port, server_ca, 'api.service.silly.test',
            ssl.TLSVersion.TLSv1_2, None)
        print('reference app TLS mode: public web, streamed response, verified service identity, and mTLS: passed')
    finally:
        app.terminate()
        app.wait(timeout=5)


def main(binary, app_binary):
    with tempfile.TemporaryDirectory() as directory:
        release_checks(binary, directory)
    with tempfile.TemporaryDirectory() as directory:
        cancellation_check(binary, directory)
    with tempfile.TemporaryDirectory() as directory:
        reference_app_check(app_binary, directory)
    print('client-auth Phase 1 release checks passed')


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
