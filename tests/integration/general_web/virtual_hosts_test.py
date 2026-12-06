"""End-to-end multi-host HTTP, HTTPS (SNI), mixed-listener, streaming, and legacy integration suite."""
import hashlib
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def make_ca_and_leaves(tmp):
    ca_key = os.path.join(tmp, 'ca.key')
    ca_cert = os.path.join(tmp, 'ca.pem')
    subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
         '-keyout', ca_key, '-out', ca_cert, '-days', '1', '-subj', '/CN=SillyVirtualHostsCA'],
        check=True, capture_output=True, timeout=10,
    )

    def make_leaf(stem, cn, sans):
        l_key = os.path.join(tmp, f'{stem}.key')
        l_csr = os.path.join(tmp, f'{stem}.csr')
        l_ext = os.path.join(tmp, f'{stem}.cnf')
        l_cert = os.path.join(tmp, f'{stem}.pem')
        subprocess.run(
            ['openssl', 'req', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', l_key, '-out', l_csr, '-subj', f'/CN={cn}'],
            check=True, capture_output=True, timeout=10,
        )
        with open(l_ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=CA:FALSE\n')
            f.write('keyUsage=digitalSignature,keyEncipherment\n')
            f.write('extendedKeyUsage=serverAuth\n')
            f.write(f'subjectAltName={sans}\n')
        subprocess.run(
            ['openssl', 'x509', '-req', '-in', l_csr, '-CA', ca_cert, '-CAkey', ca_key,
             '-CAcreateserial', '-out', l_cert, '-days', '1', '-extfile', l_ext],
            check=True, capture_output=True, timeout=10,
        )
        der = subprocess.run(
            ['openssl', 'x509', '-in', l_cert, '-outform', 'DER'],
            check=True, capture_output=True, timeout=10,
        ).stdout
        return l_cert, l_key, hashlib.sha256(der).hexdigest()

    leaf0 = make_leaf('api', 'api.silly.test', 'DNS:api.silly.test,DNS:alt.silly.test,DNS:switched.silly.test,DNS:shared.silly.test')
    leaf1 = make_leaf('web', 'web.silly.test', 'DNS:web.silly.test,DNS:shared.silly.test')
    return ca_cert, leaf0, leaf1


def alloc_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def wait_port_ready(address):
    until = time.monotonic() + 5
    while True:
        try:
            with socket.create_connection(address, timeout=1):
                return
        except OSError:
            if time.monotonic() >= until:
                raise
            time.sleep(0.05)


class BufferedReader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def _read_more(self):
        chunk = self.sock.recv(4096)
        if not chunk:
            return False
        self.buf.extend(chunk)
        return True

    def read_until(self, marker):
        while True:
            idx = self.buf.find(marker)
            if idx >= 0:
                end = idx + len(marker)
                out = bytes(self.buf[:end])
                del self.buf[:end]
                return out
            if not self._read_more():
                raise EOFError('unexpected EOF before header end')

    def read_exact(self, n):
        while len(self.buf) < n:
            if not self._read_more():
                raise EOFError('unexpected EOF reading body')
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_chunked(self):
        out = bytearray()
        while True:
            line = self.read_until(b'\r\n')[:-2]
            size = int(line.split(b';', 1)[0], 16)
            if size == 0:
                while True:
                    trailer = self.read_until(b'\r\n')
                    if trailer == b'\r\n':
                        break
                return bytes(out)
            out.extend(self.read_exact(size))
            crlf = self.read_exact(2)
            assert crlf == b'\r\n', crlf

    def read_eof(self):
        while self._read_more():
            pass
        out = bytes(self.buf)
        self.buf.clear()
        return out


def read_http_response(reader):
    raw_head = reader.read_until(b'\r\n\r\n').decode('latin1')
    lines = raw_head.split('\r\n')
    status_line = lines[0]
    status = int(status_line.split(' ', 2)[1])
    headers = {}
    for line in lines[1:]:
        if not line:
            continue
        k, v = line.split(':', 1)
        headers[k.strip().lower()] = v.strip()
    if headers.get('transfer-encoding', '').lower() == 'chunked':
        body = reader.read_chunked().decode('utf-8')
    elif 'content-length' in headers:
        body = reader.read_exact(int(headers['content-length'])).decode('utf-8')
    else:
        body = reader.read_eof().decode('utf-8')
    return status, headers, body


def send_and_read(reader, sock, req_bytes):
    sock.sendall(req_bytes)
    return read_http_response(reader)


def http_once(port, raw_req):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        reader = BufferedReader(sock)
        return send_and_read(reader, sock, raw_req.encode('ascii'))


def make_tls_context(ca_cert, check_hostname=True):
    ctx = ssl.create_default_context(cafile=ca_cert)
    ctx.check_hostname = check_hostname
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_alpn_protocols(['http/1.1'])
    return ctx


def https_once(port, ca_cert, sni, raw_req, check_hostname=True):
    ctx = make_tls_context(ca_cert, check_hostname=check_hostname)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            fp = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            reader = BufferedReader(tls)
            status, headers, body = send_and_read(reader, tls, raw_req.encode('ascii'))
            return fp, status, headers, body


def test_mixed_with_defaults(binary, ca_cert, leaf0, leaf1):
    fp0, fp1 = leaf0[2], leaf1[2]
    http_port = alloc_port()
    https_port = alloc_port()
    https2_port = alloc_port()
    admin_port = alloc_port()
    app = subprocess.Popen([
        binary, 'mixed', str(http_port), str(https_port), str(admin_port),
        leaf0[0], leaf0[1], leaf1[0], leaf1[1], '1', '1', 'alt.silly.test', str(https2_port),
    ])
    try:
        wait_port_ready(('127.0.0.1', http_port))
        wait_port_ready(('127.0.0.1', https_port))
        wait_port_ready(('127.0.0.1', https2_port))
        wait_port_ready(('127.0.0.1', admin_port))

        # 1. Wildcard 0.0.0.0 HTTP listener accessed via 127.0.0.1.
        st, _, body = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 200 and body == 'api-health|listener=0|scope=1', (st, body)
        st, _, body = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 200 and body == 'web-health|listener=0|scope=2', (st, body)

        # Explicit :port binding vs portless / wrong port.
        st, _, body = http_once(http_port, f'GET /health HTTP/1.1\r\nHost: port.silly.test:{http_port}\r\nConnection: close\r\n\r\n')
        assert st == 200 and body == 'api-health|listener=0|scope=1', (st, body)
        st, _, _ = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: port.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 421, st
        st, _, _ = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: port.silly.test:9999\r\nConnection: close\r\n\r\n')
        assert st == 421, st

        # 2. HTTP keep-alive scope switching (never inherits prior scope).
        with socket.create_connection(('127.0.0.1', http_port), timeout=5) as sock:
            reader = BufferedReader(sock)
            st, _, body = send_and_read(reader, sock, b'GET /health HTTP/1.1\r\nHost: api.silly.test\r\n\r\n')
            assert st == 200 and body == 'api-health|listener=0|scope=1', (st, body)
            st, _, body = send_and_read(reader, sock, b'GET /health HTTP/1.1\r\nHost: web.silly.test\r\n\r\n')
            assert st == 200 and body == 'web-health|listener=0|scope=2', (st, body)
            st, _, body = send_and_read(reader, sock, b'GET /only-web HTTP/1.1\r\nHost: web.silly.test\r\n\r\n')
            assert st == 200 and body == 'web-only|listener=0', (st, body)
            st, _, _ = send_and_read(reader, sock, b'GET /only-web HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
            assert st == 404, st

        # 3. 405/Allow, 413 body limits, 400, and 421 on HTTP.
        st, hdrs, _ = http_once(http_port, 'DELETE /health HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 405 and 'GET' in hdrs.get('allow', ''), (st, hdrs)
        st, hdrs, _ = http_once(http_port, 'OPTIONS /health HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 204 and 'GET' in hdrs.get('allow', ''), (st, hdrs)

        st, _, body = http_once(http_port, 'POST /upload HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 8\r\nConnection: close\r\n\r\n12345678')
        assert st == 200 and body == 'api-upload|len=8', (st, body)
        st, _, _ = http_once(http_port, 'POST /upload HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 9\r\nConnection: close\r\n\r\n123456789')
        assert st == 413, st

        st, _, _ = http_once(http_port, 'GET /health HTTP/1.1\r\nConnection: close\r\n\r\n')
        assert st == 400, st
        st, _, _ = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: api.silly.test\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 400, st
        st, _, _ = http_once(http_port, 'GET /health HTTP/1.0\r\n\r\n')
        assert st == 400, st

        st, _, _ = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: unknown.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 421, st
        st, _, _ = http_once(http_port, 'GET /admin/status HTTP/1.1\r\nHost: admin.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 421, st

        # 4. Executor lanes on HTTP.
        st, _, body = http_once(http_port, 'POST /lane/h1 HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd')
        assert st == 200 and body == 'api-lane|id=h1|listener=0|scope=1', (st, body)
        st, _, _ = http_once(http_port, 'POST /lane/h2 HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 9\r\nConnection: close\r\n\r\n123456789')
        assert st == 413, st
        st, _, body = http_once(http_port, 'POST /lane/h3 HTTP/1.1\r\nHost: web.silly.test\r\nContent-Length: 9\r\nConnection: close\r\n\r\n123456789')
        assert st == 200 and body == 'web-lane|id=h3|listener=0|scope=2', (st, body)

        # 5. Multi-host HTTPS with per-SNI verified leaf certs + decoupled SNI vs Host.
        fp, st, _, body = https_once(https_port, ca_cert, 'api.silly.test', 'GET /health HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'api-health|listener=1|scope=1', (fp, st, body)
        fp, st, _, body = https_once(https_port, ca_cert, 'alt.silly.test', 'GET /health HTTP/1.1\r\nHost: alt.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'api-health|listener=1|scope=1', (fp, st, body)

        # Each worker builds its own route plan from the shared declaration.
        # The TLS map's temporary projected bindings are gone before these
        # verified alias handshakes begin.
        alias_workers = set()
        for _ in range(12):
            fp, st, _, body = https_once(https_port, ca_cert, 'alt.silly.test',
                'GET /worker HTTP/1.1\r\nHost: alt.silly.test\r\nConnection: close\r\n\r\n')
            assert fp == fp0 and st == 200, (fp, st, body)
            assert body.startswith('api-worker|owner='), body
            alias_workers.add(int(body.split('=', 1)[1]))
        assert len(alias_workers) >= 2, alias_workers

        fp, st, _, body = https_once(https_port, ca_cert, 'web.silly.test', 'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp1 and st == 200 and body == 'web-health|listener=1|scope=2', (fp, st, body)

        # Same SNI name resolves through two listener-local maps and two route scopes.
        fp, st, _, body = https_once(https_port, ca_cert, 'shared.silly.test',
            'GET /health HTTP/1.1\r\nHost: shared.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'api-health|listener=1|scope=1', (fp, st, body)
        fp, st, _, body = https_once(https2_port, ca_cert, 'shared.silly.test',
            'GET /health HTTP/1.1\r\nHost: shared.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp1 and st == 200 and body == 'web-health|listener=2|scope=2', (fp, st, body)

        # Decoupled: SNI api.silly.test (verified fp0), HTTP Host: web.silly.test -> web scope.
        fp, st, _, body = https_once(https_port, ca_cert, 'api.silly.test', 'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'web-health|listener=1|scope=2', (fp, st, body)
        # Unknown HTTP Host on HTTPS with default_host("web") -> web scope.
        fp, st, _, body = https_once(https_port, ca_cert, 'api.silly.test', 'GET /health HTTP/1.1\r\nHost: unknown.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'web-health|listener=1|scope=2', (fp, st, body)
        # Unknown SNI falls back to default cert (fp1) and default_host("web").
        fp, st, _, body = https_once(https_port, ca_cert, 'unknown.silly.test', 'GET /health HTTP/1.1\r\nHost: unknown.silly.test\r\nConnection: close\r\n\r\n', check_hostname=False)
        assert fp == fp1 and st == 200 and body == 'web-health|listener=1|scope=2', (fp, st, body)

        # 6. HTTPS keep-alive scope switching + executor lane over HTTPS.
        ctx = make_tls_context(ca_cert, check_hostname=True)
        with socket.create_connection(('127.0.0.1', https_port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname='api.silly.test') as tls:
                assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == fp0
                reader = BufferedReader(tls)
                st, _, body = send_and_read(reader, tls, b'GET /health HTTP/1.1\r\nHost: api.silly.test\r\n\r\n')
                assert st == 200 and body == 'api-health|listener=1|scope=1', (st, body)
                st, _, body = send_and_read(reader, tls, b'GET /health HTTP/1.1\r\nHost: web.silly.test\r\n\r\n')
                assert st == 200 and body == 'web-health|listener=1|scope=2', (st, body)
                st, _, body = send_and_read(reader, tls, b'GET /only-web HTTP/1.1\r\nHost: web.silly.test\r\n\r\n')
                assert st == 200 and body == 'web-only|listener=1', (st, body)
                st, _, body = send_and_read(reader, tls, b'POST /lane/s1 HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 4\r\n\r\nwxyz')
                assert st == 200 and body == 'api-lane|id=s1|listener=1|scope=1', (st, body)
                st, _, _ = send_and_read(reader, tls, b'GET /only-web HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
                assert st == 404, st

        # 7. Private admin listener isolation.
        st, _, body = http_once(admin_port, 'GET /admin/status HTTP/1.1\r\nHost: admin.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 200 and body == 'admin-secret|listener=3', (st, body)
        st, _, _ = http_once(admin_port, 'GET /only-web HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 404, st
    finally:
        app.terminate()
        app.wait(timeout=5)


def test_mixed_without_defaults(binary, ca_cert, leaf0, leaf1):
    fp0 = leaf0[2]
    http_port = alloc_port()
    https_port = alloc_port()
    https2_port = alloc_port()
    admin_port = alloc_port()
    app = subprocess.Popen([
        binary, 'mixed', str(http_port), str(https_port), str(admin_port),
        leaf0[0], leaf0[1], leaf1[0], leaf1[1], '-1', '0', 'alt.silly.test', str(https2_port),
    ])
    try:
        wait_port_ready(('127.0.0.1', https_port))
        # Valid SNI, unknown HTTP Host -> 421 Misdirected Request over HTTPS.
        fp, st, _, _ = https_once(https_port, ca_cert, 'api.silly.test', 'GET /health HTTP/1.1\r\nHost: unknown.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 421, (fp, st)
        # Valid SNI, admin Host on public HTTPS listener -> 421 Misdirected Request.
        fp, st, _, _ = https_once(https_port, ca_cert, 'api.silly.test', 'GET /admin/status HTTP/1.1\r\nHost: admin.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 421, (fp, st)
        # Unknown or missing SNI fails TLS handshake when no default cert is set.
        for bad_sni in ('unknown.silly.test', None):
            try:
                https_once(https_port, ca_cert, bad_sni, 'GET /health HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n', check_hostname=False)
                raise AssertionError(f'expected TLS handshake failure for SNI={bad_sni!r}')
            except ssl.SSLError:
                pass
    finally:
        app.terminate()
        app.wait(timeout=5)


def test_changed_alias_declaration(binary, ca_cert, leaf0, leaf1):
    http_port = alloc_port()
    https_port = alloc_port()
    https2_port = alloc_port()
    admin_port = alloc_port()
    switched_alias = 'switched.silly.test'
    app = subprocess.Popen([
        binary, 'mixed', str(http_port), str(https_port), str(admin_port),
        leaf0[0], leaf0[1], leaf1[0], leaf1[1], '1', '1', switched_alias, str(https2_port),
    ])
    try:
        wait_port_ready(('127.0.0.1', https_port))
        # One changed declaration selects API identity and API HTTP scope.
        fp, st, _, body = https_once(https_port, ca_cert, switched_alias,
            f'GET /health HTTP/1.1\r\nHost: {switched_alias}\r\nConnection: close\r\n\r\n')
        assert fp == leaf0[2] and st == 200 and body == 'api-health|listener=1|scope=1', (fp, st, body)

        # Former alias no longer selects API identity or API scope.
        fp, st, _, body = https_once(https_port, ca_cert, 'alt.silly.test',
            'GET /health HTTP/1.1\r\nHost: alt.silly.test\r\nConnection: close\r\n\r\n',
            check_hostname=False)
        assert fp == leaf1[2] and st == 200 and body == 'web-health|listener=1|scope=2', (fp, st, body)
    finally:
        app.terminate()
        app.wait(timeout=5)


def test_https_streaming(binary, ca_cert, leaf0, leaf1):
    fp0, fp1 = leaf0[2], leaf1[2]
    port = alloc_port()
    app = subprocess.Popen([
        binary, 'stream', str(port), leaf0[0], leaf0[1], leaf1[0], leaf1[1],
    ])
    try:
        wait_port_ready(('127.0.0.1', port))
        fp, st, _, body = https_once(port, ca_cert, 'api.silly.test', 'GET /stream/st1 HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'api-stream|host=api|scope=1|id=st1', (fp, st, body)
        fp, st, _, body = https_once(port, ca_cert, 'web.silly.test', 'GET /stream/st2 HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp1 and st == 200 and body == 'web-stream|host=web|scope=2|id=st2', (fp, st, body)
    finally:
        app.terminate()
        app.wait(timeout=5)


def test_legacy_unscoped(binary):
    port = alloc_port()
    app = subprocess.Popen([binary, 'legacy', str(port)])
    try:
        wait_port_ready(('127.0.0.1', port))
        st, _, body = http_once(port, 'GET /legacy-check HTTP/1.1\r\nHost: anything.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 200 and body == 'legacy-ok|/legacy-check', (st, body)
        st, _, body = http_once(port, 'GET /legacy-check HTTP/1.0\r\n\r\n')
        assert st == 200 and body == 'legacy-ok|/legacy-check', (st, body)
    finally:
        app.terminate()
        app.wait(timeout=5)


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        ca_cert, leaf0, leaf1 = make_ca_and_leaves(tmp)
        test_mixed_with_defaults(binary, ca_cert, leaf0, leaf1)
        test_mixed_without_defaults(binary, ca_cert, leaf0, leaf1)
        test_changed_alias_declaration(binary, ca_cert, leaf0, leaf1)
        test_https_streaming(binary, ca_cert, leaf0, leaf1)
        test_legacy_unscoped(binary)
    print('virtual hosts integration suite passed')


if __name__ == '__main__':
    main(sys.argv[1])
