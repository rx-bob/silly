"""Exercise peer-visible SNI certificate selection against the buffered HTTPS server."""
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
         '-keyout', ca_key, '-out', ca_cert, '-days', '1', '-subj', '/CN=SillySNITestCA',
         '-addext', 'basicConstraints=critical,CA:TRUE',
         '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
         '-addext', 'subjectKeyIdentifier=hash'],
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
            f.write('basicConstraints=critical,CA:FALSE\n')
            f.write('subjectKeyIdentifier=hash\n')
            f.write('authorityKeyIdentifier=keyid,issuer\n')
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

    leaf0 = make_leaf('api', 'api.example.com', 'DNS:api.example.com,DNS:alt.example.com')
    leaf1 = make_leaf('web', 'web.example.com', 'DNS:web.example.com')
    return ca_cert, leaf0, leaf1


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


def request_once(address, ca_cert, sni, path, host_header, check_hostname=True):
    ctx = ssl.create_default_context(cafile=ca_cert)
    ctx.check_hostname = check_hostname
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_alpn_protocols(['http/1.1'])
    with socket.create_connection(address, timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            fp = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            alpn = tls.selected_alpn_protocol()
            req = f'GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n'
            tls.sendall(req.encode('ascii'))
            chunks = []
            while True:
                data = tls.recv(4096)
                if not data:
                    break
                chunks.append(data)
            response = b''.join(chunks).decode('utf-8')
            assert response.startswith('HTTP/1.1 200 '), response
            assert response.endswith(path), response
            return fp, alpn


def resume_same_name(address, ca_cert, name, expected_fp):
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        if version == ssl.TLSVersion.TLSv1_3 and not ssl.HAS_TLSv1_3:
            continue
        ctx = ssl.create_default_context(cafile=ca_cert)
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_alpn_protocols(['http/1.1'])
        session = None
        for attempt in range(2):
            with socket.create_connection(address, timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=name, session=session) as tls:
                    assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == expected_fp
                    assert tls.session_reused == (attempt == 1)
                    request = f'GET /resume HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n'
                    tls.sendall(request.encode('ascii'))
                    chunks = []
                    while True:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    response = b''.join(chunks)
                    assert response.startswith(b'HTTP/1.1 200 ') and response.endswith(b'/resume')
                    session = tls.session
                    assert session.has_ticket


def concurrent_handshakes(address, ca_cert, fp0, fp1):
    ctx_a = ssl.create_default_context(cafile=ca_cert)
    ctx_a.check_hostname = True
    ctx_a.verify_mode = ssl.CERT_REQUIRED
    ctx_a.set_alpn_protocols(['http/1.1'])

    in_a, out_a = ssl.MemoryBIO(), ssl.MemoryBIO()
    client_a = ctx_a.wrap_bio(in_a, out_a, server_hostname='api.example.com')
    try:
        client_a.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello_a = out_a.read()
    assert len(hello_a) > 5

    with socket.create_connection(address, timeout=5) as raw_a:
        raw_a.sendall(hello_a[:5])


        obs_b_fp, obs_b_alpn = request_once(
            address, ca_cert, 'web.example.com', '/concurrent-b', 'web.example.com',
        )
        assert obs_b_fp == fp1 and obs_b_alpn == 'http/1.1', (obs_b_fp, obs_b_alpn)

        raw_a.sendall(hello_a[5:])
        while True:
            try:
                client_a.do_handshake()
                break
            except ssl.SSLWantReadError:
                if out_a.pending:
                    raw_a.sendall(out_a.read())
                record = raw_a.recv(16384)
                assert record
                in_a.write(record)
        if out_a.pending:
            raw_a.sendall(out_a.read())
        obs_a_fp = hashlib.sha256(client_a.getpeercert(binary_form=True)).hexdigest()
        assert obs_a_fp == fp0, (obs_a_fp, fp0)
        assert client_a.selected_alpn_protocol() == 'http/1.1'
        client_a.write(b'GET /concurrent-a HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n')
        while out_a.pending:
            raw_a.sendall(out_a.read())
        chunks = []
        while True:
            try:
                chunk = client_a.read(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            except ssl.SSLWantReadError:
                record = raw_a.recv(16384)
                if not record:
                    break
                in_a.write(record)
            except ssl.SSLZeroReturnError:
                break
        resp_a = b''.join(chunks).decode('utf-8')
        assert resp_a.startswith('HTTP/1.1 200 ') and resp_a.endswith('/concurrent-a'), resp_a


def run_server(binary, leaf0, leaf1, default_idx):
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    address = ('127.0.0.1', port)
    app = subprocess.Popen([
        binary, leaf0[0], leaf0[1], leaf1[0], leaf1[1], str(default_idx), str(port),
    ])
    wait_port_ready(address)
    return app, address


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        ca_cert, leaf0, leaf1 = make_ca_and_leaves(tmp)
        fp0, fp1 = leaf0[2], leaf1[2]
        assert fp0 != fp1


        app, address = run_server(binary, leaf0, leaf1, 1)
        try:
            assert request_once(address, ca_cert, 'api.example.com', '/api', 'api.example.com') == (fp0, 'http/1.1')
            assert request_once(address, ca_cert, 'alt.example.com', '/alt', 'alt.example.com') == (fp0, 'http/1.1')
            assert request_once(address, ca_cert, 'web.example.com', '/web', 'web.example.com') == (fp1, 'http/1.1')

            assert request_once(address, ca_cert, 'unknown.example.com', '/unk', 'unknown.example.com', check_hostname=False) == (fp1, 'http/1.1')
            assert request_once(address, ca_cert, None, '/none', 'web.example.com', check_hostname=False) == (fp1, 'http/1.1')

            try:
                request_once(address, ca_cert, 'wrong.example.com', '/wrong', 'wrong.example.com', check_hostname=True)
                raise AssertionError('expected hostname verification failure')
            except ssl.SSLCertVerificationError:
                pass

            resume_same_name(address, ca_cert, 'api.example.com', fp0)
            resume_same_name(address, ca_cert, 'alt.example.com', fp0)
            resume_same_name(address, ca_cert, 'web.example.com', fp1)
            concurrent_handshakes(address, ca_cert, fp0, fp1)
        finally:
            app.terminate()
            app.wait(timeout=5)


        app, address = run_server(binary, leaf0, leaf1, -1)
        try:
            assert request_once(address, ca_cert, 'api.example.com', '/api', 'api.example.com') == (fp0, 'http/1.1')
            assert request_once(address, ca_cert, 'web.example.com', '/web', 'web.example.com') == (fp1, 'http/1.1')
            for bad_sni in ('unknown.example.com', None):
                try:
                    request_once(address, ca_cert, bad_sni, '/fail', 'unknown.example.com', check_hostname=False)
                    raise AssertionError(f'expected TLS handshake failure for SNI={bad_sni!r}')
                except ssl.SSLError:
                    pass
        finally:
            app.terminate()
            app.wait(timeout=5)

    print('TLS SNI server certificate selection passed')


if __name__ == '__main__':
    main(sys.argv[1])
