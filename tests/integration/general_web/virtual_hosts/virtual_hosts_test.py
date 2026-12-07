"""End-to-end multi-host HTTP, HTTPS (SNI), mixed-listener, streaming, and legacy integration suite."""
import hashlib
from concurrent.futures import ThreadPoolExecutor
import os
import re
import socket
import shutil
import ssl
import subprocess
import sys
import tempfile
import time


def openssl_command():
    configured = os.environ.get('OPENSSL')
    brewed = '/opt/homebrew/opt/openssl@3.6/bin/openssl'
    return configured or (brewed if os.path.exists(brewed) else shutil.which('openssl'))


def make_ca_and_leaves(tmp):
    ca_key = os.path.join(tmp, 'ca.key')
    ca_cert = os.path.join(tmp, 'ca.pem')
    subprocess.run(
        [openssl_command(), 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
         '-keyout', ca_key, '-out', ca_cert, '-days', '1', '-subj', '/CN=SillyVirtualHostsCA',
         '-addext', 'basicConstraints=critical,CA:TRUE',
         '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash'],
        check=True, capture_output=True, timeout=10,
    )

    def make_leaf(stem, cn, sans):
        l_key = os.path.join(tmp, f'{stem}.key')
        l_csr = os.path.join(tmp, f'{stem}.csr')
        l_ext = os.path.join(tmp, f'{stem}.cnf')
        l_cert = os.path.join(tmp, f'{stem}.pem')
        subprocess.run(
            [openssl_command(), 'req', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', l_key, '-out', l_csr, '-subj', f'/CN={cn}'],
            check=True, capture_output=True, timeout=10,
        )
        with open(l_ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=CA:FALSE\n')
            f.write('keyUsage=digitalSignature,keyEncipherment\n')
            f.write('extendedKeyUsage=serverAuth\n')
            f.write('subjectKeyIdentifier=hash\n')
            f.write('authorityKeyIdentifier=keyid,issuer\n')
            f.write(f'subjectAltName={sans}\n')
        subprocess.run(
            [openssl_command(), 'x509', '-req', '-in', l_csr, '-CA', ca_cert, '-CAkey', ca_key,
             '-CAcreateserial', '-out', l_cert, '-days', '1', '-extfile', l_ext],
            check=True, capture_output=True, timeout=10,
        )
        der = subprocess.run(
            [openssl_command(), 'x509', '-in', l_cert, '-outform', 'DER'],
            check=True, capture_output=True, timeout=10,
        ).stdout
        return l_cert, l_key, hashlib.sha256(der).hexdigest()

    leaf0 = make_leaf('api', 'api.silly.test', 'DNS:api.silly.test,DNS:api.service.silly.test,DNS:alt.silly.test,DNS:web.silly.test,DNS:switched.silly.test,DNS:shared.silly.test,DNS:admin.silly.test')
    leaf1 = make_leaf('web', 'web.silly.test', 'DNS:web.silly.test,DNS:web.service.silly.test,DNS:shared.silly.test')
    return ca_cert, leaf0, leaf1


def make_client_auth_material(tmp):
    def command(*args):
        subprocess.run(args, check=True, capture_output=True, timeout=10)

    def make_ca(stem):
        key = os.path.join(tmp, f'{stem}-ca.key')
        cert = os.path.join(tmp, f'{stem}-ca.pem')
        command(openssl_command(), 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
            '-out', cert, '-days', '1', '-subj', f'/CN={stem} Client CA',
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash')
        return cert, key

    def make_client(stem, ca):
        cert, key = os.path.join(tmp, f'{stem}-client.pem'), os.path.join(tmp, f'{stem}-client.key')
        csr, ext = os.path.join(tmp, f'{stem}-client.csr'), os.path.join(tmp, f'{stem}-client.cnf')
        command(openssl_command(), 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
            '-out', csr, '-subj', f'/CN={stem} client')
        with open(ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=critical,CA:FALSE\n')
            f.write('keyUsage=critical,digitalSignature\n')
            f.write('extendedKeyUsage=clientAuth\n')
            f.write('subjectKeyIdentifier=hash\n')
            f.write('authorityKeyIdentifier=keyid,issuer\n')
        command(openssl_command(), 'x509', '-req', '-in', csr, '-CA', ca[0], '-CAkey', ca[1],
            '-CAcreateserial', '-out', cert, '-days', '1', '-extfile', ext)
        return cert, key

    ca_a, ca_b, ca_other = make_ca('service-a'), make_ca('service-b'), make_ca('other')
    return ca_a[0], ca_b[0], make_client('service-a', ca_a), make_client('service-b', ca_b), make_client('other', ca_other)


def make_dual_identity_material(tmp):
    ca_key = os.path.join(tmp, 'dual-ca.key')
    ca_cert = os.path.join(tmp, 'dual-ca.pem')
    subprocess.run([openssl_command(), 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', ca_key, '-out', ca_cert, '-days', '1', '-subj', '/CN=SillyDualCA',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash'],
        check=True, capture_output=True, timeout=10)

    def command(*args):
        subprocess.run(args, check=True, capture_output=True, timeout=10)

    def make_intermediate(stem):
        key, csr, cert = (os.path.join(tmp, f'{stem}.{ext}') for ext in ('key', 'csr', 'pem'))
        ext = os.path.join(tmp, f'{stem}.cnf')
        command(openssl_command(), 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
            '-out', csr, '-subj', f'/CN={stem} intermediate')
        with open(ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n')
            f.write('subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
        command(openssl_command(), 'x509', '-req', '-in', csr, '-CA', ca_cert, '-CAkey', ca_key,
            '-CAcreateserial', '-out', cert, '-days', '1', '-extfile', ext)
        return key, cert

    def make_leaf(stem, key_kind, issuer):
        issuer_key, issuer_cert = issuer
        key, csr, cert = (os.path.join(tmp, f'{stem}.{ext}') for ext in ('key', 'csr', 'pem'))
        ext, chain = os.path.join(tmp, f'{stem}.cnf'), os.path.join(tmp, f'{stem}-chain.pem')
        if key_kind == 'ec':
            command(openssl_command(), 'genpkey', '-algorithm', 'EC', '-pkeyopt',
                'ec_paramgen_curve:prime256v1', '-pkeyopt', 'ec_param_enc:named_curve', '-out', key)
            command(openssl_command(), 'req', '-new', '-key', key, '-out', csr, '-subj', '/CN=api.silly.test')
        else:
            command(openssl_command(), 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
                '-out', csr, '-subj', f'/CN={stem}.silly.test')
        with open(ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n')
            f.write('subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
            sans = ('DNS:web.silly.test' if stem == 'web-rsa' else
                    'DNS:api.silly.test,DNS:alt.silly.test,DNS:switched.silly.test')
            f.write(f'extendedKeyUsage=serverAuth\nsubjectAltName={sans}\n')
        command(openssl_command(), 'x509', '-req', '-in', csr, '-CA', issuer_cert, '-CAkey', issuer_key,
            '-CAcreateserial', '-out', cert, '-days', '1', '-extfile', ext)
        with open(chain, 'wb') as out, open(cert, 'rb') as leaf, open(issuer_cert, 'rb') as intermediate:
            out.write(leaf.read()); out.write(intermediate.read())
        der = subprocess.run([openssl_command(), 'x509', '-in', cert, '-outform', 'DER'],
            check=True, capture_output=True, timeout=10).stdout
        issuer_der = subprocess.run([openssl_command(), 'x509', '-in', issuer_cert, '-outform', 'DER'],
            check=True, capture_output=True, timeout=10).stdout
        return chain, key, hashlib.sha256(der).hexdigest(), hashlib.sha256(issuer_der).hexdigest()

    rsa = make_leaf('api-rsa', 'rsa', make_intermediate('rsa-issuer'))
    ec = make_leaf('api-ec', 'ec', make_intermediate('ec-issuer'))
    web = make_leaf('web-rsa', 'rsa', make_intermediate('web-issuer'))
    return ca_cert, rsa, ec, web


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


def make_mtls_client_context(server_ca, client=None, check_hostname=True):
    ctx = make_tls_context(server_ca, check_hostname=check_hostname)
    if client:
        ctx.load_cert_chain(client[0], client[1])
    return ctx


def https_once(port, ca_cert, sni, raw_req, check_hostname=True):
    ctx = make_tls_context(ca_cert, check_hostname=check_hostname)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            fp = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            reader = BufferedReader(tls)
            status, headers, body = send_and_read(reader, tls, raw_req.encode('ascii'))
            return fp, status, headers, body


def https_client_once(port, server_ca, sni, client, raw_req, check_hostname=True):
    ctx = make_mtls_client_context(server_ca, client, check_hostname)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            fp = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            reader = BufferedReader(tls)
            status, headers, body = send_and_read(reader, tls, raw_req.encode('ascii'))
            return fp, status, headers, body


def https_identity_once(port, ca_cert, sni, version, cipher=None, raw_req=None):
    ctx = make_tls_context(ca_cert)
    ctx.minimum_version = version
    ctx.maximum_version = version
    if cipher:
        ctx.set_ciphers(cipher)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            fp = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            if raw_req is None:
                return fp, tls.version()
            reader = BufferedReader(tls)
            status, headers, body = send_and_read(reader, tls, raw_req.encode('ascii'))
            return fp, tls.version(), status, headers, body


def openssl_s_client_identity(port, ca_cert, sni, signature, request):
    openssl = openssl_command()
    assert openssl and os.path.exists(openssl), 'OpenSSL CLI is required for routed TLS 1.3 cases'
    result = subprocess.run([openssl, 's_client', '-connect', f'127.0.0.1:{port}',
        '-servername', sni, '-verify_hostname', sni, '-verify_return_error',
        '-CAfile', ca_cert, '-tls1_3', '-sigalgs', signature, '-showcerts'],
        input=request.encode('ascii'), capture_output=True, timeout=10)
    output = result.stdout.decode('latin1', errors='replace')
    certs = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', output, re.S)
    fingerprints = [hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest() for pem in certs]
    return result, output, fingerprints


def test_dual_identity_runtime(binary, tmp):
    ca, rsa, ec, web = make_dual_identity_material(tmp)
    http_port, https_port, admin_port = alloc_port(), alloc_port(), alloc_port()
    app = subprocess.Popen([binary, 'dual', str(http_port), str(https_port), str(admin_port),
        rsa[0], rsa[1], ec[0], ec[1], web[0], web[1], '0', '1', 'alt.silly.test'])
    try:
        wait_port_ready(('127.0.0.1', https_port))
        cases = [
            ('api.silly.test', ssl.TLSVersion.TLSv1_2, 'ECDHE-RSA-AES128-GCM-SHA256', rsa[2]),
            ('alt.silly.test', ssl.TLSVersion.TLSv1_2, 'ECDHE-ECDSA-AES128-GCM-SHA256', ec[2]),
        ]
        for sni, version, cipher, expected_fp in cases:
            fp, observed_version = https_identity_once(https_port, ca, sni, version, cipher)
            assert observed_version == 'TLSv1.2'
            if expected_fp:
                assert fp == expected_fp, (sni, version, fp, expected_fp)
            else:
                assert fp in (rsa[2], ec[2]), (sni, version, fp)



        request = ''
        for sni, signature, expected_leaf, expected_issuer in (
            ('api.silly.test', 'rsa_pss_rsae_sha256', rsa[2], rsa[3]),
            ('alt.silly.test', 'ecdsa_secp256r1_sha256', ec[2], ec[3]),
        ):
            result, output, fingerprints = openssl_s_client_identity(
                https_port, ca, sni, signature, request)
            assert result.returncode == 0, result.stderr.decode('latin1', errors='replace')
            assert fingerprints == [expected_leaf, expected_issuer], (
                fingerprints, output, result.stderr.decode('latin1', errors='replace'))

        rejected, rejected_output, rejected_fingerprints = openssl_s_client_identity(
            https_port, ca, 'web.silly.test', 'ecdsa_secp256r1_sha256', '')
        assert rejected.returncode != 0 and not rejected_fingerprints, (
            rejected.returncode, rejected_output, rejected.stderr.decode('latin1', errors='replace'))


        try:
            https_identity_once(https_port, ca, 'web.silly.test', ssl.TLSVersion.TLSv1_2,
                'ECDHE-ECDSA-AES128-GCM-SHA256')
            raise AssertionError('ECDSA-only client unexpectedly connected to RSA-only web')
        except ssl.SSLError:
            pass
        fp, version, status, _, body = https_identity_once(https_port, ca, 'web.silly.test',
            ssl.TLSVersion.TLSv1_2, 'ECDHE-RSA-AES128-GCM-SHA256',
            'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == web[2] and version == 'TLSv1.2' and status == 200 and body == 'web-health|listener=1|scope=2'


        fp, version, status, _, body = https_identity_once(https_port, ca, 'alt.silly.test',
            ssl.TLSVersion.TLSv1_2, 'ECDHE-ECDSA-AES128-GCM-SHA256',
            'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == ec[2] and status == 200 and body == 'web-health|listener=1|scope=2'
    finally:
        app.terminate()
        app.wait(timeout=5)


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


        st, _, body = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 200 and body == 'api-health|listener=0|scope=1', (st, body)
        st, _, body = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 200 and body == 'web-health|listener=0|scope=2', (st, body)


        st, _, body = http_once(http_port, f'GET /health HTTP/1.1\r\nHost: port.silly.test:{http_port}\r\nConnection: close\r\n\r\n')
        assert st == 200 and body == 'api-health|listener=0|scope=1', (st, body)
        st, _, _ = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: port.silly.test\r\nConnection: close\r\n\r\n')
        assert st == 421, st
        st, _, _ = http_once(http_port, 'GET /health HTTP/1.1\r\nHost: port.silly.test:9999\r\nConnection: close\r\n\r\n')
        assert st == 421, st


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


        st, _, body = http_once(http_port, 'POST /lane/h1 HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd')
        assert st == 200 and body == 'api-lane|id=h1|listener=0|scope=1', (st, body)
        st, _, _ = http_once(http_port, 'POST /lane/h2 HTTP/1.1\r\nHost: api.silly.test\r\nContent-Length: 9\r\nConnection: close\r\n\r\n123456789')
        assert st == 413, st
        st, _, body = http_once(http_port, 'POST /lane/h3 HTTP/1.1\r\nHost: web.silly.test\r\nContent-Length: 9\r\nConnection: close\r\n\r\n123456789')
        assert st == 200 and body == 'web-lane|id=h3|listener=0|scope=2', (st, body)


        fp, st, _, body = https_once(https_port, ca_cert, 'api.silly.test', 'GET /health HTTP/1.1\r\nHost: api.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'api-health|listener=1|scope=1', (fp, st, body)
        fp, st, _, body = https_once(https_port, ca_cert, 'alt.silly.test', 'GET /health HTTP/1.1\r\nHost: alt.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'api-health|listener=1|scope=1', (fp, st, body)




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


        fp, st, _, body = https_once(https_port, ca_cert, 'shared.silly.test',
            'GET /health HTTP/1.1\r\nHost: shared.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'api-health|listener=1|scope=1', (fp, st, body)
        fp, st, _, body = https_once(https2_port, ca_cert, 'shared.silly.test',
            'GET /health HTTP/1.1\r\nHost: shared.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp1 and st == 200 and body == 'web-health|listener=2|scope=2', (fp, st, body)


        fp, st, _, body = https_once(https_port, ca_cert, 'api.silly.test', 'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'web-health|listener=1|scope=2', (fp, st, body)

        fp, st, _, body = https_once(https_port, ca_cert, 'api.silly.test', 'GET /health HTTP/1.1\r\nHost: unknown.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 200 and body == 'web-health|listener=1|scope=2', (fp, st, body)

        fp, st, _, body = https_once(https_port, ca_cert, 'unknown.silly.test', 'GET /health HTTP/1.1\r\nHost: unknown.silly.test\r\nConnection: close\r\n\r\n', check_hostname=False)
        assert fp == fp1 and st == 200 and body == 'web-health|listener=1|scope=2', (fp, st, body)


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

        with socket.create_connection(('127.0.0.1', https_port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname='web.silly.test') as tls:
                reader = BufferedReader(tls)
                for _ in range(100):
                    st, _, body = send_and_read(reader, tls,
                        b'GET /health HTTP/1.1\r\nHost: web.silly.test\r\n\r\n')
                    assert st == 200 and body == 'web-health|listener=1|scope=2', (st, body)
        print('all-disabled TLS public keep-alive requests: 100 passed')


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

        fp, st, _, _ = https_once(https_port, ca_cert, 'api.silly.test', 'GET /health HTTP/1.1\r\nHost: unknown.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 421, (fp, st)

        fp, st, _, _ = https_once(https_port, ca_cert, 'api.silly.test', 'GET /admin/status HTTP/1.1\r\nHost: admin.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == fp0 and st == 421, (fp, st)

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

        fp, st, _, body = https_once(https_port, ca_cert, switched_alias,
            f'GET /health HTTP/1.1\r\nHost: {switched_alias}\r\nConnection: close\r\n\r\n')
        assert fp == leaf0[2] and st == 200 and body == 'api-health|listener=1|scope=1', (fp, st, body)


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


def test_client_auth_scopes(binary, server_ca, leaf0, clients):
    ca_a, ca_b, client_a, client_b, unrelated = clients
    port = alloc_port()
    app = subprocess.Popen([binary, 'auth', str(port), leaf0[0], leaf0[1], ca_a, ca_b, '1'])
    hidden = []
    try:
        wait_port_ready(('127.0.0.1', port))
        for path in (ca_a, ca_b):
            hidden_path = path + '.prepared'
            os.replace(path, hidden_path)
            hidden.append((path, hidden_path))
        fp, status, _, body = https_once(port, server_ca, 'unknown.silly.test',
            'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n',
            check_hostname=False)
        assert fp == leaf0[2] and status == 200 and body == 'web-health|listener=1|scope=2', (fp, status, body)
        fp, status, _, body = https_once(port, server_ca, None,
            'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n',
            check_hostname=False)
        assert fp == leaf0[2] and status == 200 and body == 'web-health|listener=1|scope=2', (fp, status, body)
        no_cert_ctx = make_mtls_client_context(server_ca)
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with no_cert_ctx.wrap_socket(raw, server_hostname='web.silly.test') as tls:
                reader = BufferedReader(tls)
                status, _, body = send_and_read(reader, tls,
                    b'GET /health HTTP/1.1\r\nHost: web.silly.test\r\n\r\n')
                assert status == 200 and body == 'web-health|listener=1|scope=2', (status, body)
                status, _, body = send_and_read(reader, tls,
                    b'GET /health HTTP/1.1\r\nHost: api.silly.test\r\n\r\n')
                assert status == 421, (status, body)

        denied_heads = [
            f'GET /health HTTP/1.1\r\nHost: node.private.silly.test\r\n\r\n',
            f'GET /health HTTP/1.1\r\nHost: port.silly.test:{port}\r\n\r\n',
            'GET https://api.silly.test/health HTTP/1.1\r\nHost: api.silly.test\r\n\r\n',
            'OPTIONS /health HTTP/1.1\r\nHost: api.silly.test\r\n\r\n',
            'POST /upload HTTP/1.1\r\nHost: api.silly.test\r\n'
                'Content-Length: 4\r\nExpect: 100-continue\r\n\r\n',
        ]
        for request_bytes in denied_heads:
            with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                with no_cert_ctx.wrap_socket(raw, server_hostname='web.silly.test') as tls:
                    reader = BufferedReader(tls)
                    tls.sendall(request_bytes.encode('ascii'))
                    status, _, body = read_http_response(reader)
                    assert status == 421, (request_bytes, status, body)
        print('auth-enabled public scope, wildcard/port/absolute, OPTIONS and Expect guards passed with CA files hidden')

        def request_case(case):
            sni, client, host, expected = case
            return https_client_once(port, server_ca, sni, client,
                f'GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n')

        sibling_cases = (
            ('web.silly.test', None, 'web.silly.test', 'web-health|listener=1|scope=2'),
            ('api.silly.test', client_a, 'api.silly.test', 'api-health|listener=1|scope=1'),
            ('admin.silly.test', client_b, 'admin.silly.test', 'admin-health|listener=1|scope=3'),
        )
        with ThreadPoolExecutor(max_workers=3) as pool:
            observed = list(pool.map(request_case, sibling_cases * 2))
        for case, response in zip(sibling_cases * 2, observed):
            _, status, _, body = response
            assert status == 200 and body == case[3], (case, status, body)
        print('concurrent sibling TLS contexts: 6 handshakes passed with CA files hidden')

        for sni, host, client, expected, rejected in (
            ('api.silly.test', 'api.silly.test', client_a, 'api-health|listener=1|scope=1', False),
            ('api.silly.test', 'api.silly.test', client_b, '', True),
            ('admin.silly.test', 'admin.silly.test', client_b, 'admin-health|listener=1|scope=3', False),
            ('admin.silly.test', 'admin.silly.test', client_a, '', True),
            ('api.silly.test', 'alt.silly.test', client_a, 'api-health|listener=1|scope=1', False),
            ('api.silly.test', 'api.silly.test', unrelated, '', True),
        ):
            try:
                _, status, _, body = https_client_once(port, server_ca, sni, client,
                    f'GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n')
            except ssl.SSLError:
                assert rejected, (sni, host, client, expected)
                continue
            assert not rejected, (sni, host, status, body)
            assert status == 200 and body == expected, (sni, host, status, body)

        ctx = make_mtls_client_context(server_ca, client_a)
        with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname='api.silly.test') as tls:
                reader = BufferedReader(tls)
                status, _, body = send_and_read(reader, tls,
                    b'GET /health HTTP/1.1\r\nHost: api.silly.test\r\n\r\n')
                assert status == 200 and body.startswith('api-health|'), (status, body)
                for authority, target in (
                    ('node.private.silly.test', '/health'),
                    (f'port.silly.test:{port}', '/health'),
                    ('api.silly.test', 'https://api.silly.test/health'),
                ):
                    request_bytes = f'GET {target} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode('ascii')
                    status, _, body = send_and_read(reader, tls, request_bytes)
                    assert status == 200 and body.startswith('api-health|'), (authority, status, body)
                status, _, body = send_and_read(reader, tls,
                    b'GET /health HTTP/1.1\r\nHost: web.silly.test\r\n\r\n')
                assert status == 200 and body.startswith('web-health|'), (status, body)
                status, _, body = send_and_read(reader, tls,
                    b'GET /admin/status HTTP/1.1\r\nHost: admin.silly.test\r\n\r\n')
                assert status == 421, (status, body)
    finally:
        app.terminate()
        app.wait(timeout=5)
        for path, hidden_path in hidden:
            os.replace(hidden_path, path)

    no_default_port = alloc_port()
    app = subprocess.Popen([binary, 'auth-nodefault', str(no_default_port), leaf0[0], leaf0[1],
        ca_a, ca_b, '-1'])
    try:
        wait_port_ready(('127.0.0.1', no_default_port))
        for sni in ('unknown.silly.test', None):
            try:
                https_once(no_default_port, server_ca, sni,
                    'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n',
                    check_hostname=False)
                raise AssertionError(f'expected default refusal for SNI={sni!r}')
            except ssl.SSLError:
                pass
        fp, status, _, body = https_once(no_default_port, server_ca, 'web.silly.test',
            'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n')
        assert fp == leaf0[2] and status == 200 and body == 'web-health|listener=1|scope=2', (fp, status, body)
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
        client_material = make_client_auth_material(tmp)
        test_mixed_with_defaults(binary, ca_cert, leaf0, leaf1)
        test_mixed_without_defaults(binary, ca_cert, leaf0, leaf1)
        test_changed_alias_declaration(binary, ca_cert, leaf0, leaf1)
        test_dual_identity_runtime(binary, tmp)
        test_https_streaming(binary, ca_cert, leaf0, leaf1)
        test_client_auth_scopes(binary, ca_cert, leaf0, client_material)
        test_legacy_unscoped(binary)
    print('virtual hosts integration suite passed')


if __name__ == '__main__':
    main(sys.argv[1])
