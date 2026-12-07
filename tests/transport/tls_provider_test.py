#!/usr/bin/env python3
"""Independent Python/OpenSSL client against the nonblocking provider fixture.

Python's LibreSSL binding cannot negotiate TLS 1.3, so the TLS 1.3 cases use the
independent C client built beside this test. Every fixture process is bounded and
reaped, so a regression fails with a one-line assertion instead of a hang.
"""
import hashlib
import os
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time

fixture, directory, policy_client = sys.argv[1:]
cert, key, ca = (os.path.join(directory, name) for name in ('server.pem', 'server.key', 'ca.pem'))
READ_TIMEOUT = 6
OPENSSL_CLI = os.environ.get('OPENSSL', 'openssl')


class Fixture:
    """Own one fixture process and always reap it, including on failure.

    Output is read from the pipe with select into a single buffer this class
    owns. Mixing a line-oriented wrapper with `communicate()` can strand lines in
    the wrapper, so every read goes through the same descriptor.
    """

    def __init__(self, certfile=cert, keyfile=key, policy=None):
        arguments = [fixture, certfile, keyfile]
        if policy is not None:
            arguments.extend(policy)
        self.process = subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.arguments = arguments
        self.buffer = bytearray()
        self.at_eof = False

    def _fill(self, deadline, timeout, message):
        """Read one chunk into the buffer, or fail when the deadline expires."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(message)
        ready, _, _ = select.select([self.process.stdout], [], [], remaining)
        if not ready:
            raise AssertionError(message)
        chunk = os.read(self.process.stdout.fileno(), 4096)
        if chunk:
            self.buffer.extend(chunk)
        else:
            self.at_eof = True

    def _take(self, end):
        text = bytes(self.buffer[:end]).decode('utf-8', 'replace')
        del self.buffer[:end + 1]
        return text

    def line(self, timeout=READ_TIMEOUT):
        deadline = time.monotonic() + timeout
        message = f'fixture printed no line within {timeout}s: {self.arguments}'
        while True:
            end = self.buffer.find(b'\n')
            if end >= 0:
                return self._take(end)
            if self.at_eof:
                if not self.buffer:
                    raise AssertionError(f'fixture closed its output before printing a line: {self.arguments}')
                text = bytes(self.buffer).decode('utf-8', 'replace')
                self.buffer.clear()
                return text
            self._fill(deadline, timeout, message)

    def rest(self, timeout=READ_TIMEOUT):
        """Every remaining line; the fixture must close its output in time."""
        deadline = time.monotonic() + timeout
        message = f'fixture did not close its output within {timeout}s: {self.arguments}'
        lines = []
        while True:
            end = self.buffer.find(b'\n')
            if end >= 0:
                lines.append(self._take(end))
            elif self.at_eof:
                if self.buffer:
                    lines.append(bytes(self.buffer).decode('utf-8', 'replace'))
                    self.buffer.clear()
                break
            else:
                self._fill(deadline, timeout, message)
        try:
            self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise AssertionError(f'fixture did not exit within {timeout}s: {self.arguments}') from None
        return lines

    def close(self):
        process = self.process
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        if process.stdout and not process.stdout.closed:
            process.stdout.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
        return False


def provider_maximum():
    result = subprocess.run([fixture, '--provider-max'], capture_output=True, text=True, timeout=10)
    value = result.stdout.strip()
    assert result.returncode == 0 and value.isdigit(), (result.returncode, value, result.stderr)
    maximum = int(value)
    assert maximum in (1, 2), maximum
    return maximum


provider_max = provider_maximum()


def parse_bounds(lines):
    assert len(lines) == 1, lines
    parts = lines[0].split()
    assert len(parts) == 3 and parts[0] == 'bounds', lines
    return int(parts[1]), int(parts[2])


def expected_bounds(minimum, maximum):
    low = 2 if minimum == '1.3' else 1
    high = {'omit': provider_max, '1.2': 1, '1.3': 2}[maximum]
    return low, high


def assert_bounds(bounds, minimum, maximum):
    assert bounds == expected_bounds(minimum, maximum), (bounds, minimum, maximum, provider_max)


def check(offer, expected, hostname='localhost', trust=True):
    with Fixture() as run:
        port = run.line()
        assert port.isdigit(), port
        context = ssl.create_default_context(cafile=ca) if trust else ssl.create_default_context()
        if offer is not None:
            context.set_alpn_protocols(offer)
        try:
            with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=hostname) as conn:
                    selected = conn.selected_alpn_protocol()
                    assert selected == expected, (offer, selected, expected)
            client_error = None
        except ssl.SSLError as error:
            client_error = error
        lines = run.rest()
        code = run.process.returncode
    assert code == 0, (code, lines)
    status, selection = map(int, lines[0].split())
    assert_bounds(parse_bounds(lines[1:]), 'omit', 'omit')
    if expected == 'failure':
        assert client_error is not None, (offer, hostname)
        assert status == -4, lines
    else:
        assert client_error is None, client_error
        assert status == 1 and selection == (1 if expected else 0), lines


def details(run):
    """Return the policy fixture's result line, negotiated line and bounds."""
    lines = run.rest()
    code = run.process.returncode
    assert code == 0, (code, lines)
    assert len(lines) == 3, lines
    status, alpn = map(int, lines[0].split())
    assert status == 1 and alpn in (0, 1), lines
    reported = lines[1].split()
    assert len(reported) == 3 and all(reported), lines
    return alpn, reported, parse_bounds(lines[2:])


def accepted(minimum, maximum, version, maximum_version, offer=None):
    """A Python client restricted to one generation must negotiate `version`."""
    with Fixture(policy=(minimum, maximum)) as run:
        port = run.line()
        assert port.isdigit(), port
        context = ssl.create_default_context(cafile=ca)
        context.maximum_version = maximum_version
        if offer is not None:
            context.set_alpn_protocols(offer)
        with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname='localhost') as conn:
                assert conn.version() == version, conn.version()
        alpn, reported, bounds = details(run)
    assert reported[0] == version, reported
    assert alpn == (1 if offer else 0), (alpn, offer)
    assert_bounds(bounds, minimum, maximum)


def rejected_by_python(minimum, maximum, maximum_version):
    with Fixture(policy=(minimum, maximum)) as run:
        port = run.line()
        assert port.isdigit(), port
        context = ssl.create_default_context(cafile=ca)
        context.maximum_version = maximum_version
        try:
            with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname='localhost'):
                    raise AssertionError('restricted client unexpectedly connected')
        except ssl.SSLError:
            pass
        lines = run.rest()
        code = run.process.returncode
    assert code == 0 and lines and lines[0].startswith('-4 '), (code, lines)
    assert_bounds(parse_bounds(lines[1:]), minimum, maximum)


def accepted_by_c(minimum, maximum, arguments=()):
    with Fixture(policy=(minimum, maximum)) as run:
        port = run.line()
        assert port.isdigit(), port
        result = subprocess.run([policy_client, port, 'localhost', ca, *arguments],
                                capture_output=True, text=True, timeout=10)
        alpn, reported, bounds = details(run)
    lines = result.stdout.strip().splitlines()
    assert result.returncode == 0 and lines, (result.returncode, result.stdout, result.stderr)
    observed = lines[0].split()


    expected_version = 'TLSv1.3' if provider_max == 2 else 'TLSv1.2'
    assert observed[0] == 'ok' and observed[1] == expected_version, lines
    assert len(observed) == 4 and observed[3] != 'none', lines
    assert alpn == 0, alpn
    assert reported == observed[1:], (reported, observed)
    assert_bounds(bounds, minimum, maximum)


def rejected_by_c(minimum, maximum, arguments):
    with Fixture(policy=(minimum, maximum)) as run:
        port = run.line()
        assert port.isdigit(), port
        result = subprocess.run([policy_client, port, 'localhost', ca, *arguments],
                                capture_output=True, text=True, timeout=10)
        lines = run.rest()
        code = run.process.returncode
    assert result.returncode != 0 and result.stdout.startswith('fail '), (result.returncode, result.stdout)
    assert code == 0 and lines and lines[0].startswith('-4 '), (code, lines)
    assert_bounds(parse_bounds(lines[1:]), minimum, maximum)


def suite_supported(name, generation):
    """Whether the linked library configures this exact suite name."""
    result = subprocess.run([fixture, '--suite-supported', name, generation],
                            capture_output=True, text=True, timeout=10)
    answer = result.stdout.strip()
    assert result.returncode == 0 and answer in ('supported', 'unsupported'), \
        (result.returncode, answer, result.stderr)
    return answer == 'supported'


def accepted_suite12(ciphers12, client_ciphers, minimum='1.2', maximum='1.2'):
    """A client pinned to the configured TLS 1.2 suite must negotiate it."""
    with Fixture(policy=(minimum, maximum, ciphers12, 'omit')) as run:
        port = run.line()
        assert port.isdigit(), port
        context = ssl.create_default_context(cafile=ca)
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(client_ciphers)
        with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname='localhost') as conn:
                assert conn.version() == 'TLSv1.2', conn.version()
                assert conn.cipher()[0] == client_ciphers, conn.cipher()
        alpn, reported, bounds = details(run)
    assert reported[0] == 'TLSv1.2' and reported[1] == client_ciphers, reported
    assert alpn == 0, alpn
    assert_bounds(bounds, minimum, maximum)


def rejected_suite12(ciphers12, client_ciphers, minimum='1.2', maximum='1.2'):
    """A client pinned to a different TLS 1.2 suite must not negotiate."""
    with Fixture(policy=(minimum, maximum, ciphers12, 'omit')) as run:
        port = run.line()
        assert port.isdigit(), port
        context = ssl.create_default_context(cafile=ca)
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(client_ciphers)
        try:
            with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname='localhost'):
                    raise AssertionError('disjoint suite client unexpectedly connected')
        except ssl.SSLError:
            pass
        lines = run.rest()
        code = run.process.returncode
    assert code == 0 and lines and lines[0].startswith('-4 '), (code, lines)
    assert_bounds(parse_bounds(lines[1:]), minimum, maximum)


def accepted_suite13(ciphers13, client_suite, minimum='1.3', maximum='1.3'):
    """The independent C client pinned to the configured TLS 1.3 suite."""
    with Fixture(policy=(minimum, maximum, 'omit', ciphers13)) as run:
        port = run.line()
        assert port.isdigit(), port
        result = subprocess.run([policy_client, port, 'localhost', ca,
                                 '--suites', client_suite, '--min', '1.3'],
                                capture_output=True, text=True, timeout=10)
        alpn, reported, bounds = details(run)
    lines = result.stdout.strip().splitlines()
    assert result.returncode == 0 and lines, (result.returncode, result.stdout, result.stderr)
    observed = lines[0].split()

    assert observed[0] == 'ok' and observed[1] == 'TLSv1.3', lines
    assert observed[2] == client_suite, lines
    assert alpn == 0, alpn
    assert reported == observed[1:], (reported, observed)
    assert_bounds(bounds, minimum, maximum)


def rejected_suite13(ciphers13, client_suite, minimum='1.3', maximum='1.3'):
    with Fixture(policy=(minimum, maximum, 'omit', ciphers13)) as run:
        port = run.line()
        assert port.isdigit(), port
        result = subprocess.run([policy_client, port, 'localhost', ca,
                                 '--suites', client_suite, '--min', '1.3'],
                                capture_output=True, text=True, timeout=10)
        lines = run.rest()
        code = run.process.returncode
    assert result.returncode != 0 and result.stdout.startswith('fail '), (result.returncode, result.stdout)
    assert code == 0 and lines and lines[0].startswith('-4 '), (code, lines)
    assert_bounds(parse_bounds(lines[1:]), minimum, maximum)


def group_supported(name):
    """Whether the linked library implements this exact group name."""
    result = subprocess.run([fixture, '--group-supported', name],
                            capture_output=True, text=True, timeout=10)
    answer = result.stdout.strip()
    assert result.returncode == 0 and answer in ('supported', 'unsupported'), \
        (result.returncode, answer, result.stderr)
    return answer == 'supported'


def group_policy(names):
    """Pin the version and suite so a configured group list is the only variable."""
    if provider_max == 2:
        return ('1.3', '1.3', 'omit', SUITE13, names)
    return ('1.2', '1.2', SUITE12, 'omit', names)


def group_client(port, names):
    arguments = ['--groups', names]
    if provider_max == 2:
        arguments += ['--suites', SUITE13, '--min', '1.3', '--max', '1.3']
    else:
        arguments += ['--ciphers', SUITE12, '--min', '1.2', '--max', '1.2']
    return subprocess.run([policy_client, port, 'localhost', ca, *arguments],
                          capture_output=True, text=True, timeout=10)


def accepted_group(names, client_groups, canonical):
    """A client offering only `client_groups` must negotiate `canonical`."""
    with Fixture(policy=group_policy(names)) as run:
        port = run.line()
        assert port.isdigit(), port
        result = group_client(port, client_groups)
        alpn, reported, bounds = details(run)
    lines = result.stdout.strip().splitlines()
    assert result.returncode == 0 and lines, (result.returncode, result.stdout, result.stderr)
    observed = lines[0].split()
    assert observed[0] == 'ok' and len(observed) == 4, (names, lines)
    version, suite = ('TLSv1.3', SUITE13) if provider_max == 2 else ('TLSv1.2', SUITE12)
    assert observed[1] == version and observed[2] == suite, (names, lines)
    assert observed[3].lower() == canonical.lower(), (names, lines)
    assert reported[2].lower() == canonical.lower(), (reported, canonical)
    assert alpn == 0, alpn
    assert_bounds(bounds, '1.3' if provider_max == 2 else '1.2',
                  '1.3' if provider_max == 2 else '1.2')


def rejected_group(names, client_groups):
    """A client whose only offered group is not configured must not connect."""
    with Fixture(policy=group_policy(names)) as run:
        port = run.line()
        assert port.isdigit(), port
        result = group_client(port, client_groups)
        lines = run.rest()
        code = run.process.returncode
    assert result.returncode != 0 and result.stdout.startswith('fail '), \
        (result.returncode, result.stdout)
    assert code == 0 and lines and lines[0].startswith('-4 '), (code, lines)
    assert_bounds(parse_bounds(lines[1:]),
                  '1.3' if provider_max == 2 else '1.2',
                  '1.3' if provider_max == 2 else '1.2')


def preference_details(run):
    """The policy fixture's result line, negotiated line, bounds and bit."""
    lines = run.rest()
    code = run.process.returncode
    assert code == 0, (code, lines)
    assert len(lines) == 4, lines
    status, alpn = map(int, lines[0].split())
    assert status == 1 and alpn == 0, lines
    reported = lines[1].split()
    assert len(reported) == 3 and all(reported), lines
    assert lines[3].startswith('preference '), lines
    return reported, parse_bounds(lines[2:3]), int(lines[3].split()[1])


def preference_offer(minimum, maximum, ciphers12, ciphers13, preference, arguments):
    """Negotiate one preference mode and report its suite and provider option bit."""
    policy = (minimum, maximum, ciphers12, ciphers13, 'omit', preference)
    with Fixture(policy=policy) as run:
        port = run.line()
        assert port.isdigit(), port
        result = subprocess.run([policy_client, port, 'localhost', ca, *arguments],
                                capture_output=True, text=True, timeout=10)
        reported, bounds, bit = preference_details(run)
    assert_bounds(bounds, minimum, maximum)
    lines = result.stdout.strip().splitlines()
    assert result.returncode == 0 and lines, (result.returncode, result.stdout, result.stderr)
    observed = lines[0].split()
    assert observed[0] == 'ok' and len(observed) == 4, lines
    assert reported == observed[1:], (reported, observed)
    return observed[1], observed[2], bit

def python_preference12(ciphers12, preference, client_ciphers):
    """A Python TLS 1.2 client offering its ciphers in a set order."""
    with Fixture(policy=('1.2', '1.2', ciphers12, 'omit', 'omit', preference)) as run:
        port = run.line()
        assert port.isdigit(), port
        context = ssl.create_default_context(cafile=ca)
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(client_ciphers)
        with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname='localhost') as conn:
                assert conn.version() == 'TLSv1.2', conn.version()
                selected = conn.cipher()[0]
        reported, bounds, bit = preference_details(run)
    assert_bounds(bounds, '1.2', '1.2')
    assert reported[0] == 'TLSv1.2' and reported[1] == selected, (reported, selected)
    return selected, bit

def policy_error(minimum, maximum, expected, certfile=cert, keyfile=key, lists=None):
    policy = (minimum, maximum) if lists is None else (minimum, maximum, *lists)
    with Fixture(certfile, keyfile, policy) as run:


        line = run.line()
        assert line == expected, (line, expected)
        lines = run.rest()
        code = run.process.returncode
    assert code == 3, (code, line, lines)
    assert lines == [], lines
    return line


def make_client_identity(ca_file, ca_key, target):
    """Create a fresh clientAuth certificate signed by the fixture CA."""
    client_key = os.path.join(target, 'client.key')
    request = os.path.join(target, 'client.csr')
    client_cert = os.path.join(target, 'client.pem')
    extensions = os.path.join(target, 'client.ext')
    with open(extensions, 'w', encoding='utf-8') as output:
        output.write('basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n')
    subprocess.run([OPENSSL_CLI, 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', client_key, '-out', request, '-subj', '/CN=silly-client'],
                   check=True, capture_output=True, timeout=10)
    subprocess.run([OPENSSL_CLI, 'x509', '-req', '-in', request, '-CA', ca_file,
                    '-CAkey', ca_key, '-CAcreateserial', '-out', client_cert,
                    '-days', '1', '-extfile', extensions],
                   check=True, capture_output=True, timeout=10)
    return client_cert, client_key


def make_ca_identity(target, stem):
    ca_key = os.path.join(target, stem + '.key')
    ca_file = os.path.join(target, stem + '.pem')
    subprocess.run([OPENSSL_CLI, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', ca_key, '-out', ca_file, '-days', '1',
                    '-subj', '/CN=' + stem,
                    '-addext', 'basicConstraints=critical,CA:TRUE',
                    '-addext', 'keyUsage=critical,keyCertSign,cRLSign'],
                   check=True, capture_output=True, timeout=10)
    return ca_file, ca_key


def make_signed_client(target, stem, issuer_cert, issuer_key):
    client_key = os.path.join(target, stem + '.key')
    request = os.path.join(target, stem + '.csr')
    client_cert = os.path.join(target, stem + '.pem')
    extensions = os.path.join(target, stem + '.ext')
    with open(extensions, 'w', encoding='utf-8') as output:
        output.write('basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n')
    subprocess.run([OPENSSL_CLI, 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', client_key, '-out', request, '-subj', '/CN=' + stem],
                   check=True, capture_output=True, timeout=10)
    subprocess.run([OPENSSL_CLI, 'x509', '-req', '-in', request, '-CA', issuer_cert,
                    '-CAkey', issuer_key, '-CAcreateserial', '-out', client_cert,
                    '-days', '1', '-extfile', extensions],
                   check=True, capture_output=True, timeout=10)
    return client_cert, client_key


for offer in (['http/1.1'], ['h2', 'http/1.1'], ['http/1.1', 'h2']):
    check(offer, 'http/1.1')
for offer in (['h2'], ['unknown']):
    check(offer, 'failure')


with Fixture() as run:
    port = run.line()
    s_client = subprocess.run([OPENSSL_CLI, 's_client', '-connect', '127.0.0.1:' + port,
                               '-servername', 'localhost', '-CAfile', ca,
                               '-verify_return_error', '-alpn', 'h2', '-msg'],
                              input='', capture_output=True, text=True, timeout=6)
    lines = run.rest()
    code = run.process.returncode
assert s_client.returncode != 0 and any(x in (s_client.stdout + s_client.stderr).lower() for x in ('no application protocol', 'alert number 120')), (s_client.stdout, s_client.stderr)
assert code == 0 and lines and lines[0].startswith('-4 '), (code, lines)
assert_bounds(parse_bounds(lines[1:]), 'omit', 'omit')
check(None, None)
check(None, 'failure', hostname='wrong.example')
check(None, 'failure', trust=False)
for certfile, keyfile in ((cert + '.missing', key), (cert, os.path.join(directory, 'ca.key'))):
    with Fixture(certfile, keyfile) as run:
        line = run.line()
        lines = run.rest()
        code = run.process.returncode
    assert line == 'context-error' and code == 3 and lines == [], (line, code, lines)

def verify_required_client(ca_file, client, version):
    with Fixture(policy=('client-auth', ca_file)) as run:
        port = run.line()
        if version == '1.3' and not ssl.HAS_TLSv1_3:
            result = subprocess.run([OPENSSL_CLI, 's_client', '-connect', '127.0.0.1:' + port,
                                     '-servername', 'localhost', '-CAfile', ca,
                                     '-verify_return_error', '-cert', client[0], '-key', client[1],
                                     '-tls1_3'], input='', capture_output=True, text=True, timeout=10)
            assert 'Verify return code: 0 (ok)' in result.stdout, (result.stdout, result.stderr)
        else:
            context = ssl.create_default_context(cafile=ca)
            bound = ssl.TLSVersion.TLSv1_3 if version == '1.3' else ssl.TLSVersion.TLSv1_2
            context.minimum_version = bound
            context.maximum_version = bound
            context.load_cert_chain(client[0], client[1])
            with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname='localhost') as conn:
                    assert conn.version() == 'TLSv' + version
                    assert not conn.session.has_ticket, conn.session
        lines = run.rest()
    assert lines[0].startswith('1 ') and lines[1].startswith('TLSv' + version + ' '), lines


def reject_required_tls12(ca_file, client=None):
    with Fixture(policy=('client-auth', ca_file)) as run:
        port = run.line()
        context = ssl.create_default_context(cafile=ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        if client:
            context.load_cert_chain(client[0], client[1])
        try:
            with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname='localhost') as conn:
                    conn.recv(1)
        except ssl.SSLError:
            pass
        else:
            raise AssertionError('required TLS 1.2 unexpectedly established with rejected credentials')
        lines = run.rest()
    assert lines and lines[0].startswith('-4 '), lines


with tempfile.TemporaryDirectory(prefix='tls-client-auth-') as auth_dir:
    client_cert, client_key = make_client_identity(ca, os.path.join(directory, 'ca.key'), auth_dir)
    versions = ['1.2', '1.3'] if provider_max == 2 else ['1.2']
    for version in versions:
        verify_required_client(ca, (client_cert, client_key), version)
    reject_required_tls12(ca)
    reject_required_tls12(ca, (cert, key))

    empty_ca = os.path.join(auth_dir, 'empty-ca.pem')
    malformed_ca = os.path.join(auth_dir, 'malformed-ca.pem')
    with open(empty_ca, 'wb'):
        pass
    with open(malformed_ca, 'w', encoding='utf-8') as output:
        output.write('not a PEM CA certificate\n')
    for invalid_ca in (empty_ca, malformed_ca, client_cert):
        with Fixture(policy=('client-auth', invalid_ca)) as run:
            assert run.line() == 'policy-error 11 -1'
            assert run.rest() == [] and run.process.returncode == 3

    bad_ca, bad_ca_key = make_ca_identity(auth_dir, 'unrelated-client-ca')
    bad_cert, bad_key = make_signed_client(auth_dir, 'unrelated-client', bad_ca, bad_ca_key)
    reject_required_tls12(ca, (bad_cert, bad_key))

    if provider_max == 2:
        with Fixture(policy=('client-auth', ca)) as run:
            port = run.line()
            result = subprocess.run([OPENSSL_CLI, 's_client', '-connect', '127.0.0.1:' + port,
                                     '-servername', 'localhost', '-CAfile', ca,
                                     '-verify_return_error', '-tls1_3', '-msg'],
                                    input='', capture_output=True, text=True, timeout=10)
            lines = run.rest()
        wire = (result.stdout + result.stderr).lower()
        assert 'certificaterequest' in wire, (result.stdout, result.stderr)
        assert lines and lines[0].startswith('-4 '), lines

        with Fixture(policy=('client-auth', ca)) as run:
            port = run.line()
            result = subprocess.run([OPENSSL_CLI, 's_client', '-connect', '127.0.0.1:' + port,
                                     '-servername', 'localhost', '-CAfile', ca,
                                     '-verify_return_error', '-cert', bad_cert, '-key', bad_key,
                                     '-tls1_3', '-msg'], input='', capture_output=True,
                                    text=True, timeout=10)
            lines = run.rest()
        wire = (result.stdout + result.stderr).lower()
        assert 'handshake [length' in wire and 'certificate' in wire, (result.stdout, result.stderr)
        assert lines and lines[0].startswith('-4 '), lines

    with Fixture() as run:
        port = run.line()
        result = subprocess.run([OPENSSL_CLI, 's_client', '-connect', '127.0.0.1:' + port,
                                 '-servername', 'localhost', '-CAfile', ca,
                                 '-verify_return_error', '-msg'], input='', capture_output=True,
                                text=True, timeout=10)
        lines = run.rest()
    assert 'CertificateRequest' not in result.stdout + result.stderr, (result.stdout, result.stderr)
    assert lines and lines[0].startswith('1 '), lines

    root_cert, root_key = make_ca_identity(auth_dir, 'intermediate-root')
    intermediate_key = os.path.join(auth_dir, 'intermediate.key')
    intermediate_csr = os.path.join(auth_dir, 'intermediate.csr')
    intermediate_cert = os.path.join(auth_dir, 'intermediate.pem')
    intermediate_ext = os.path.join(auth_dir, 'intermediate.ext')
    with open(intermediate_ext, 'w', encoding='utf-8') as output:
        output.write('basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n')
    subprocess.run([OPENSSL_CLI, 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', intermediate_key, '-out', intermediate_csr,
                    '-subj', '/CN=rank7-intermediate'], check=True, capture_output=True, timeout=10)
    subprocess.run([OPENSSL_CLI, 'x509', '-req', '-in', intermediate_csr, '-CA', root_cert,
                    '-CAkey', root_key, '-CAcreateserial', '-out', intermediate_cert,
                    '-days', '1', '-extfile', intermediate_ext], check=True,
                   capture_output=True, timeout=10)
    intermediate_client, intermediate_client_key = make_signed_client(
        auth_dir, 'intermediate-client', intermediate_cert, intermediate_key)
    intermediate_chain = os.path.join(auth_dir, 'intermediate-client-chain.pem')
    with open(intermediate_chain, 'wb') as output:
        for path in (intermediate_client, intermediate_cert):
            with open(path, 'rb') as source:
                output.write(source.read())
    for version in versions:
        verify_required_client(intermediate_cert, (intermediate_chain, intermediate_client_key), version)
    print('intermediate-only client CA verified:', ', '.join(versions))

    ca_a, ca_a_key = make_ca_identity(auth_dir, 'bundle-ca-a')
    ca_b, ca_b_key = make_ca_identity(auth_dir, 'bundle-ca-b')
    client_a, key_a = make_signed_client(auth_dir, 'bundle-client-a', ca_a, ca_a_key)
    client_b, key_b = make_signed_client(auth_dir, 'bundle-client-b', ca_b, ca_b_key)
    ca_bundle = os.path.join(auth_dir, 'client-ca-bundle.pem')
    with open(ca_bundle, 'wb') as output:
        for path in (ca_a, ca_b):
            with open(path, 'rb') as source:
                output.write(source.read())
    for client_cert, client_key in ((client_a, key_a), (client_b, key_b)):
        for version in versions:
            verify_required_client(ca_bundle, (client_cert, client_key), version)
    print('two-root client CA bundle verified for both roots:', ', '.join(versions))

    help_result = subprocess.run([OPENSSL_CLI, 's_client', '-help'],
                                 capture_output=True, timeout=10)
    if b'-enable_server_rpk' in help_result.stdout + help_result.stderr:
        spki = subprocess.run([OPENSSL_CLI, 'pkey', '-in', key, '-pubout', '-outform', 'DER'],
                              check=True, capture_output=True, timeout=10).stdout
        pin = hashlib.sha256(spki).hexdigest()
        for version in ('-tls1_2', '-tls1_3'):
            with Fixture(policy=('client-auth-rpk', ca_a)) as run:
                port = run.line()
                if port == 'policy-error 10 -1':
                    assert run.rest() == [] and run.process.returncode == 3
                    print('RPK X.509 client auth unsupported by linked provider')
                    break
                result = subprocess.run([
                    OPENSSL_CLI, 's_client', '-connect', '127.0.0.1:' + port,
                    '-enable_server_rpk', '-dane_tlsa_domain', 'localhost',
                    '-dane_tlsa_rrdata', '3 1 1 ' + pin, '-verify_return_error',
                    '-cert', client_a, '-key', key_a, '-alpn', 'http/1.1', version,
                ], input='', capture_output=True, text=True, timeout=10)
                lines = run.rest()
            assert lines and lines[0].startswith('1 '), (version, result.stdout, result.stderr, lines)
            assert 'raw public key negotiated' in result.stdout.lower(), result.stdout
            assert 'matched the peer raw public key' in result.stdout and 'Verify return code: 0 (ok)' in result.stdout
            if result.returncode != 0:
                assert 'unexpected eof while reading' in result.stderr.lower(), result.stderr
            with Fixture(policy=('client-auth-rpk', ca_a)) as run:
                port = run.line()
                missing = subprocess.run([
                    OPENSSL_CLI, 's_client', '-connect', '127.0.0.1:' + port,
                    '-enable_server_rpk', '-dane_tlsa_domain', 'localhost',
                    '-dane_tlsa_rrdata', '3 1 1 ' + pin, '-verify_return_error', version,
                ], input='', capture_output=True, text=True, timeout=10)
                rejected = run.rest()
            assert rejected and rejected[0].startswith('-4 '), (version, missing.stdout, missing.stderr, rejected)
            print('RPK server identity with X.509 client auth:', version, 'verified; absent client rejected')
        with Fixture('ignored', 'ignored', ['map', 'omit', 'omit', 'omit', 'omit', 'omit', 'omit', '0',
                     'auth-fallback', 'add', cert, key,
                     'client-auth', ca_a, 'auth-scope', 'api', 'rpk', key,
                     'bind', '0', 'localhost', 'bind', '1', 'api.example.com', 'count', '3']) as run:
            header = run.line()
            if header == 'map-error 10 1 -1':
                assert run.rest() == [] and run.process.returncode == 3
            else:
                assert header == 'map 2 2 0', header
                port = run.line()
                with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
                    with ssl.create_default_context(cafile=ca).wrap_socket(raw, server_hostname='localhost'):
                        pass
                for client_files in ((client_a, key_a), None):
                    arguments = [
                        OPENSSL_CLI, 's_client', '-connect', '127.0.0.1:' + port,
                        '-servername', 'api.example.com', '-enable_server_rpk',
                        '-dane_tlsa_domain', 'api.example.com', '-dane_tlsa_rrdata', '3 1 1 ' + pin,
                        '-verify_return_error', '-tls1_3',
                    ]
                    if client_files:
                        arguments.extend(['-cert', client_files[0], '-key', client_files[1]])
                    observed = subprocess.run(arguments, input='', capture_output=True, text=True, timeout=10)
                    if client_files:
                        assert 'raw public key negotiated' in observed.stdout.lower(), observed.stdout
                        assert 'matched the peer raw public key' in observed.stdout, observed.stdout
                lines = run.rest()
                assert lines == ['session 1 0 0', 'session 1 0 1', 'session -4 0 1'], lines
                print('mixed X.509 public / RPK client-auth SNI contexts passed')
    else:
        print('RPK X.509 client auth not covered: client OpenSSL has no RPK option')


with Fixture(policy=('client-auth', os.path.join(directory, 'missing-ca.pem'))) as run:
    line = run.line()
    lines = run.rest()
    assert line == 'policy-error 11 -1' and run.process.returncode == 3 and lines == [], (line, lines)





accepted('1.2', 'omit', 'TLSv1.2', ssl.TLSVersion.TLSv1_2)
accepted('omit', '1.2', 'TLSv1.2', ssl.TLSVersion.TLSv1_2)
accepted('1.2', 'omit', 'TLSv1.2', ssl.TLSVersion.TLSv1_2, offer=['http/1.1'])
accepted_by_c('omit', 'omit')
if provider_max == 2:
    accepted('1.2', '1.3', 'TLSv1.2', ssl.TLSVersion.TLSv1_2)
    accepted_by_c('1.3', 'omit')
    accepted_by_c('1.3', '1.3')
    rejected_by_python('1.3', '1.3', ssl.TLSVersion.TLSv1_2)
    rejected_by_python('1.3', 'omit', ssl.TLSVersion.TLSv1_2)
    rejected_by_c('omit', '1.2', ('--min', '1.3'))
else:
    policy_error('1.3', 'omit', 'policy-error 2 -1')
    policy_error('1.3', '1.3', 'policy-error 2 -1')


policy_error('1.3', '1.2', 'policy-error 2 -1')


policy_error('code:3', 'omit', 'policy-error 2 -1')
policy_error('omit', 'code:9', 'policy-error 2 -1')
policy_error('banana', 'omit', 'fixture-argument')
policy_error('1.1', 'omit', 'fixture-argument')



diagnostic = policy_error('omit', 'omit', 'policy-error 1 -1', cert, os.path.join(directory, 'ca.key'))
assert cert not in diagnostic and key not in diagnostic and ca not in diagnostic, diagnostic
with open(key, 'rb') as material:
    assert b'PRIVATE KEY' not in diagnostic.encode(), diagnostic




policy_error('omit', 'omit', 'policy-error 1 -1', '')
policy_error('omit', 'omit', 'policy-error 3 1', '', lists=('ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER',))
policy_error('omit', 'omit', 'policy-error 3 -1', '', lists=('NOT-A-CIPHER',))




SUITE12 = 'ECDHE-RSA-AES128-GCM-SHA256'
SUITE12_OTHER = 'ECDHE-RSA-AES256-GCM-SHA384'
SUITE13 = 'TLS_AES_128_GCM_SHA256'
SUITE13_OTHER = 'TLS_AES_256_GCM_SHA384'
accepted_suite12(SUITE12, SUITE12)
accepted_suite12(f'{SUITE12}:{SUITE12_OTHER}', SUITE12_OTHER)
rejected_suite12(SUITE12, SUITE12_OTHER)
if provider_max == 2:
    accepted_suite13(SUITE13, SUITE13)
    accepted_suite13(f'{SUITE13}:{SUITE13_OTHER}', SUITE13_OTHER)
    rejected_suite13(SUITE13, SUITE13_OTHER)



policy_error('omit', 'omit', 'policy-error 3 1', lists=(f'{SUITE12}:NOT-A-CIPHER', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 0', lists=(f'NOT-A-CIPHER:{SUITE12}', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=(SUITE13, 'omit'))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=('omit', SUITE12))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=('-AES128-SHA', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=('', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=('omit', ''))
policy_error('omit', 'omit', 'policy-error 3 0', lists=('HIGH', 'omit'))



policy_error('omit', 'omit', 'policy-error 3 0', lists=('AES128,AES256', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 1', lists=(f'{SUITE12}:AES128 SHA256', 'omit'))
if provider_max == 2:
    policy_error('1.3', 'omit', 'policy-error 3 -1', lists=(SUITE12, 'omit'))
else:
    policy_error('1.3', 'omit', 'policy-error 2 -1', lists=(SUITE12, 'omit'))
policy_error('omit', '1.2', 'policy-error 3 -1', lists=('omit', SUITE13))



optional = None
if provider_max == 2:
    optional = next((name for name in ('TLS_AEGIS_256_SHA512', 'TLS_AEGIS_128L_SHA256')
                     if suite_supported(name, '1.3')), None)
if optional is None:
    policy_error('omit', 'omit', 'policy-error 3 -1', lists=('omit', 'TLS_AEGIS_256_SHA512'))
    print('optional AEGIS suite absent from the linked provider and refused')
else:
    accepted_suite13(optional, optional)
    print(f'optional suite {optional} negotiated')




assert group_supported('X25519') and group_supported('secp256r1'), 'linked provider lost a required group'
accepted_group('X25519', 'X25519', 'x25519')
accepted_group('X25519:secp256r1', 'secp256r1', 'secp256r1')
accepted_group('x25519', 'X25519', 'x25519')
accepted_group('P-256', 'P-256', 'secp256r1')
rejected_group('X25519', 'secp256r1')
rejected_group('X25519', 'P-256')
rejected_group('secp256r1', 'X25519')



accepted_group('X25519:secp256r1', 'secp256r1:X25519', 'secp256r1')
accepted_group('X25519:secp256r1', 'X25519:secp256r1', 'x25519')
accepted_group('secp256r1:X25519', 'X25519:secp256r1', 'x25519')


policy_error('omit', 'omit', 'policy-error 4 1', lists=('omit', 'omit', 'X25519:NOT-A-GROUP'))
policy_error('omit', 'omit', 'policy-error 4 0', lists=('omit', 'omit', 'NOT-A-GROUP:X25519'))
policy_error('omit', 'omit', 'policy-error 4 1', lists=('omit', 'omit', 'X25519:secp256r1,ffdhe2048'))
policy_error('omit', 'omit', 'policy-error 4 -1', lists=('omit', 'omit', ''))





for prefix in ('?', '*', '-', '+', '!', '@', '='):
    policy_error('omit', 'omit', 'policy-error 4 0', lists=('omit', 'omit', f'{prefix}X25519'))




if not group_supported('X25519MLKEM768'):
    policy_error('omit', 'omit', 'policy-error 4 0', lists=('omit', 'omit', 'X25519MLKEM768'))
    print('optional hybrid group absent from the linked provider and refused')
elif provider_max == 2:
    accepted_group('X25519MLKEM768', 'X25519MLKEM768', 'X25519MLKEM768')
    accepted_group('X25519:X25519MLKEM768', 'X25519MLKEM768', 'X25519MLKEM768')

    accepted_group('X25519MLKEM768:secp256r1', 'secp256r1:X25519MLKEM768', 'secp256r1')
    accepted_group('secp256r1:X25519MLKEM768', 'X25519MLKEM768:secp256r1', 'X25519MLKEM768')
    print('optional hybrid group X25519MLKEM768 negotiated')
else:
    with Fixture(policy=group_policy('X25519MLKEM768')) as run:
        port = run.line()
        assert port.isdigit(), port
    print('optional hybrid group X25519MLKEM768 prepared but not negotiable below TLS 1.3')






SERVER12 = f'{SUITE12}:{SUITE12_OTHER}'
CLIENT12 = f'{SUITE12_OTHER}:{SUITE12}'
SERVER13 = f'{SUITE13}:{SUITE13_OTHER}'
CLIENT13 = f'{SUITE13_OTHER}:{SUITE13}'
CLIENT12_ARGS = ('--ciphers', CLIENT12, '--min', '1.2', '--max', '1.2')
SERVER12_ARGS = ('--ciphers', SERVER12, '--min', '1.2', '--max', '1.2')
CLIENT13_ARGS = ('--suites', CLIENT13, '--min', '1.3', '--max', '1.3')
probe = subprocess.run([fixture, '--provider-preference'], capture_output=True, text=True, timeout=10)
assert probe.returncode == 0 and probe.stdout.strip() in ('0', '1'), (probe.returncode, probe.stdout)
provider_bit = int(probe.stdout.strip())



version, suite, bit = preference_offer('1.2', '1.2', SERVER12, 'omit', 'server', CLIENT12_ARGS)
assert (version, suite, bit) == ('TLSv1.2', SUITE12, 1), (version, suite, bit)
version, suite, bit = preference_offer('1.2', '1.2', SERVER12, 'omit', 'client', CLIENT12_ARGS)
assert (version, suite, bit) == ('TLSv1.2', SUITE12_OTHER, 0), (version, suite, bit)
version, suite, bit = preference_offer('1.2', '1.2', SERVER12, 'omit', 'provider', CLIENT12_ARGS)
assert (suite, bit) == (SUITE12_OTHER, provider_bit), (suite, bit, provider_bit)
version, suite, bit = preference_offer('1.2', '1.2', SERVER12, 'omit', 'omit', CLIENT12_ARGS)
assert (suite, bit) == (SUITE12_OTHER, provider_bit), (suite, bit, provider_bit)



selected, bit = python_preference12(SERVER12, 'server', CLIENT12)
assert (selected, bit) == (SUITE12, 1), (selected, bit)
selected, bit = python_preference12(SERVER12, 'client', CLIENT12)
assert (selected, bit) == (SUITE12_OTHER, 0), (selected, bit)


version, suite, bit = preference_offer('1.2', '1.2', CLIENT12, 'omit', 'server', CLIENT12_ARGS)
assert (suite, bit) == (SUITE12_OTHER, 1), (suite, bit)
version, suite, bit = preference_offer('1.2', '1.2', CLIENT12, 'omit', 'client', SERVER12_ARGS)
assert (suite, bit) == (SUITE12, 0), (suite, bit)
if provider_max == 2:
    version, suite, bit = preference_offer('1.3', '1.3', 'omit', SERVER13, 'server', CLIENT13_ARGS)
    assert (version, suite, bit) == ('TLSv1.3', SUITE13, 1), (version, suite, bit)
    version, suite, bit = preference_offer('1.3', '1.3', 'omit', SERVER13, 'client', CLIENT13_ARGS)
    assert (version, suite, bit) == ('TLSv1.3', SUITE13_OTHER, 0), (version, suite, bit)
    version, suite, bit = preference_offer('1.3', '1.3', 'omit', SERVER13, 'provider', CLIENT13_ARGS)
    assert (suite, bit) == (SUITE13_OTHER, provider_bit), (suite, bit, provider_bit)
    version, suite, bit = preference_offer('1.3', '1.3', 'omit', CLIENT13, 'server', CLIENT13_ARGS)
    assert (suite, bit) == (SUITE13_OTHER, 1), (suite, bit)


with Fixture() as run:
    port = run.line()
    assert port.isdigit(), port
    legacy = subprocess.run([policy_client, port, 'localhost', ca],
                            capture_output=True, text=True, timeout=10)
    legacy_lines = run.rest()
    legacy_code = run.process.returncode


assert legacy_code == 0 and len(legacy_lines) == 2, (legacy_code, legacy_lines)
legacy_status, legacy_alpn = map(int, legacy_lines[0].split())
assert legacy_status == 1 and legacy_alpn == 0, legacy_lines
assert parse_bounds(legacy_lines[1:]) == (1, provider_max), legacy_lines
legacy_observed = legacy.stdout.strip().splitlines()
assert legacy.returncode == 0 and legacy_observed, (legacy.returncode, legacy.stdout, legacy.stderr)
legacy_observed = legacy_observed[0].split()
assert legacy_observed[0] == 'ok' and len(legacy_observed) == 4, legacy_observed
version, suite, bit = preference_offer('omit', 'omit', 'omit', 'omit', 'omit', ())
assert (version, suite) == (legacy_observed[1], legacy_observed[2]), (version, suite, legacy_observed)
assert bit == provider_bit, bit

version, suite, bit = preference_offer('omit', 'omit', 'omit', 'omit', 'server', ())
assert bit == 1 and suite != 'none', (version, suite, bit)


policy_error('omit', 'omit', 'policy-error 5 -1', lists=('omit', 'omit', 'omit', 'code:7'))
policy_error('omit', 'omit', 'policy-error 5 -1', lists=('omit', 'omit', 'omit', 'code:3'))
policy_error('omit', 'omit', 'policy-error 5 -1', lists=('omit', 'omit', 'omit', 'code:-1'))
policy_error('1.3', '1.2', 'policy-error 2 -1', lists=('omit', 'omit', 'omit', 'code:7'))
policy_error('omit', 'omit', 'policy-error 3 1',
             lists=(f'{SUITE12}:NOT-A-CIPHER', 'omit', 'omit', 'code:7'))
policy_error('omit', 'omit', 'policy-error 4 1',
             lists=('omit', 'omit', 'X25519:NOT-A-GROUP', 'code:7'))
policy_error('omit', 'omit', 'fixture-argument', lists=('omit', 'omit', 'omit', 'banana'))
print('provider cipher preference passed')

print('provider group lists passed')
print('provider ALPN, verification and startup failures passed')
print('provider policy bounds, publication and startup diagnostics passed')
print('provider suite membership and cipher diagnostics passed')


def map_error(policy, default, verbs, expected):
    with Fixture('ignored', 'ignored', ['map', *policy, default, *verbs]) as run:
        lines = run.rest()
        code = run.process.returncode
    assert code == 3 and lines == [expected], (code, lines, expected)


def map_probe_ssl(port, sni, alpn=None, cafile=None, check_hostname=False,
                  ciphers=None, tls_version=None, client=None):
    if cafile is not None:
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = check_hostname
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if client:
        ctx.load_cert_chain(client[0], client[1])
    if ciphers:
        ctx.set_ciphers(ciphers)
    if tls_version == '1.2':
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if alpn:
        ctx.set_alpn_protocols(alpn)
    with socket.create_connection(('127.0.0.1', int(port)), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            fingerprint = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            return tls.version(), tls.cipher()[0], tls.selected_alpn_protocol(), fingerprint


def map_serve(policy, default, verbs, probes):
    with Fixture('ignored', 'ignored', ['map', *policy, default, *verbs, 'count', str(len(probes))]) as run:
        header = run.line()
        port = run.line()
        assert port.isdigit(), (header, port)
        client_results = []
        for kind, sni, extra in probes:
            if kind == 'c':
                result = subprocess.run(
                    [policy_client, port, sni, ca, *extra],
                    capture_output=True, text=True, timeout=10,
                )
                client_results.append(('c', result))
            elif kind == 'py-fail':
                try:
                    if isinstance(extra, dict):
                        obs = map_probe_ssl(port, sni, **extra)
                    else:
                        obs = map_probe_ssl(port, sni, extra)
                    client_results.append(('py-ok', obs))
                except ssl.SSLError as exc:
                    client_results.append(('py-fail', type(exc).__name__))
            else:
                if isinstance(extra, dict):
                    obs = map_probe_ssl(port, sni, **extra)
                else:
                    obs = map_probe_ssl(port, sni, extra)
                client_results.append(('py', obs))
        lines = run.rest()
        code = run.process.returncode
    assert code == 0, (code, header, lines)
    return header, lines, client_results


with tempfile.TemporaryDirectory() as tmp:
    other_key = os.path.join(tmp, 'other.key')
    alt_key = os.path.join(tmp, 'alt.key')
    alt_csr = os.path.join(tmp, 'alt.csr')
    alt_cert = os.path.join(tmp, 'alt.pem')
    alt_ext = os.path.join(tmp, 'alt.cnf')
    subprocess.run(
        [OPENSSL_CLI, 'genrsa', '-out', other_key, '2048'],
        check=True, capture_output=True, timeout=10,
    )
    subprocess.run(
        [OPENSSL_CLI, 'req', '-newkey', 'rsa:2048', '-nodes',
         '-keyout', alt_key, '-out', alt_csr, '-subj', '/CN=localhost'],
        check=True, capture_output=True, timeout=10,
    )
    with open(alt_ext, 'w', encoding='utf-8') as f:
        f.write('subjectAltName=DNS:localhost,DNS:api.example.com,DNS:alt.example.com\n')
    subprocess.run(
        [OPENSSL_CLI, 'x509', '-req', '-in', alt_csr, '-CA', ca,
         '-CAkey', os.path.join(directory, 'ca.key') if os.path.exists(os.path.join(directory, 'ca.key')) else alt_key,
         '-CAcreateserial', '-out', alt_cert, '-days', '1', '-extfile', alt_ext],
        capture_output=True, timeout=10,
    )
    if not os.path.exists(alt_cert):

        subprocess.run(
            [OPENSSL_CLI, 'x509', '-req', '-in', alt_csr, '-signkey', alt_key,
             '-out', alt_cert, '-days', '1', '-extfile', alt_ext],
            check=True, capture_output=True, timeout=10,
        )

    default_policy = ('omit', 'omit', 'omit', 'omit', 'omit', 'omit')




    map_error(default_policy, 'omit',
              ['add', cert, key, 'bind', '0', 'api.example.com', 'bind', '0', 'api.example.com'],
              'map-error 8 -1 0')
    map_error(default_policy, 'omit',
              ['add', cert, key, 'add', cert, key,
               'bind', '1', 'one.example.com', 'bind', '0', 'API.Example.COM.',
               'bind', '1', 'api.example.com'],
              'map-error 8 -1 1')


    for bad_name in ('', '.', '*.example.com', '127.0.0.1', 'example.123',
                     '-bad.example.com', 'bad-.example.com', 'ex\u00e4mple.com'):
        map_error(default_policy, 'omit',
                  ['add', cert, key, 'bind', '0', bad_name],
                  'map-error 7 -1 -1')


    map_error(default_policy, 'omit',
              ['add', cert, key, 'add', os.path.join(tmp, 'missing.pem'), key,
               'bind', '0', 'localhost', 'bind', '1', 'api.example.com'],
              'map-error 1 1 -1')
    map_error(default_policy, 'omit',
              ['add', cert, key, 'add', cert, other_key,
               'bind', '0', 'localhost', 'bind', '1', 'api.example.com'],
              'map-error 1 1 -1')


    map_error(default_policy, 'omit',
              ['add', cert, key, 'add', alt_cert, alt_key, 'bind', '0', 'localhost'],
              'map-error 9 1 -1')
    map_error(default_policy, 'omit',
              ['add', cert, key, 'bind', '0', 'localhost', 'bind', '5', 'api.example.com'],
              'map-error 9 5 -1')
    map_error(default_policy, '1',
              ['add', cert, key, 'bind', '0', 'localhost'],
              'map-error 9 1 -1')



    policy_12 = ('1.2', '1.2', SERVER12, 'omit', 'omit', 'server')
    header, lines, results = map_serve(
        policy_12, '1',
        ['add', cert, key, 'add', cert, key,
         'bind', '0', 'localhost', 'bind', '0', 'alt.example.com',
         'bind', '1', 'api.example.com'],
        [('c', 'localhost', ()),
         ('py', 'ALT.Example.COM.', ['http/1.1']),
         ('py', 'api.example.com', None),
         ('py', 'unknown.example.com', None)],
    )
    assert header == 'map 2 3 1', header
    assert lines == [
        'session 1 0 0',
        'session 1 1 0',
        'session 1 0 1',
        'session 1 0 1',
    ], lines
    kind0, res0 = results[0]
    obs0 = res0.stdout.strip().splitlines()[0].split()
    assert res0.returncode == 0 and obs0[0] == 'ok', (res0.returncode, res0.stdout, res0.stderr)
    assert obs0[1] == 'TLSv1.2' and obs0[2] == SUITE12, obs0
    for kind, obs in results[1:]:
        assert obs[0] == 'TLSv1.2' and obs[1] == SUITE12, obs
    assert results[1][1][2] == 'http/1.1', results[1]


    header, lines, results = map_serve(
        default_policy, 'omit',
        ['add', cert, key, 'add', cert, key,
         'bind', '0', 'localhost', 'bind', '1', 'api.example.com'],
        [('c', 'localhost', ()),
         ('py', 'api.example.com', None),
         ('py-fail', 'unknown.example.com', None),
         ('py-fail', None, None)],
    )
    assert header == 'map 2 2 -1', header
    assert lines == [
        'session 1 0 0',
        'session 1 0 1',
        'session -4 0 -1',
        'session -4 0 -1',
    ], lines
    assert results[2][0] == 'py-fail' and results[3][0] == 'py-fail', results



    tmp_ca_key = os.path.join(tmp, 'tmp_ca.key')
    tmp_ca_cert = os.path.join(tmp, 'tmp_ca.pem')
    subprocess.run(
        [OPENSSL_CLI, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
         '-keyout', tmp_ca_key, '-out', tmp_ca_cert, '-days', '1', '-subj', '/CN=SillyTestCA',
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
            [OPENSSL_CLI, 'req', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', l_key, '-out', l_csr, '-subj', f'/CN={cn}'],
            check=True, capture_output=True, timeout=10,
        )
        with open(l_ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=CA:FALSE\n')
            f.write('keyUsage=digitalSignature,keyEncipherment\n')
            f.write('extendedKeyUsage=serverAuth\n')
            f.write(f'subjectAltName={sans}\n')
        subprocess.run(
            [OPENSSL_CLI, 'x509', '-req', '-in', l_csr, '-CA', tmp_ca_cert, '-CAkey', tmp_ca_key,
             '-CAcreateserial', '-out', l_cert, '-days', '1', '-extfile', l_ext],
            check=True, capture_output=True, timeout=10,
        )
        der = subprocess.run(
            [OPENSSL_CLI, 'x509', '-in', l_cert, '-outform', 'DER'],
            check=True, capture_output=True, timeout=10,
        ).stdout
        return l_cert, l_key, hashlib.sha256(der).hexdigest()

    leaf0_cert, leaf0_key, fp0 = make_leaf('leaf0', 'localhost', 'DNS:localhost,DNS:alt.example.com')
    leaf1_cert, leaf1_key, fp1 = make_leaf('leaf1', 'api.example.com', 'DNS:api.example.com')
    assert fp0 != fp1

    header, lines, results = map_serve(
        default_policy, '1',
        ['add', leaf0_cert, leaf0_key, 'add', leaf1_cert, leaf1_key,
         'bind', '0', 'localhost', 'bind', '0', 'alt.example.com',
         'bind', '1', 'api.example.com'],
        [('py', 'localhost', {'alpn': ['http/1.1'], 'cafile': tmp_ca_cert, 'check_hostname': True}),
         ('py', 'alt.example.com', {'alpn': ['http/1.1'], 'cafile': tmp_ca_cert, 'check_hostname': True}),
         ('py', 'ALT.Example.COM.', {'alpn': ['http/1.1'], 'cafile': tmp_ca_cert, 'check_hostname': False}),
         ('py', 'api.example.com', {'alpn': ['http/1.1'], 'cafile': tmp_ca_cert, 'check_hostname': True}),
         ('py', 'unknown.example.com', {'cafile': tmp_ca_cert, 'check_hostname': False}),
         ('py', None, {'cafile': tmp_ca_cert, 'check_hostname': False}),
         ('py-fail', 'wrong.example.com', {'cafile': tmp_ca_cert, 'check_hostname': True})],
    )
    assert header == 'map 2 3 1', header
    assert lines == [
        'session 1 1 0',
        'session 1 1 0',
        'session 1 1 0',
        'session 1 1 1',
        'session 1 0 1',
        'session 1 0 1',
        'session -4 0 1',
    ], lines
    assert results[0][1][2] == 'http/1.1' and results[0][1][3] == fp0, results[0]
    assert results[1][1][2] == 'http/1.1' and results[1][1][3] == fp0, results[1]
    assert results[2][1][2] == 'http/1.1' and results[2][1][3] == fp0, results[2]
    assert results[3][1][2] == 'http/1.1' and results[3][1][3] == fp1, results[3]
    assert results[4][1][3] == fp1, results[4]
    assert results[5][1][3] == fp1, results[5]
    assert results[6] == ('py-fail', 'SSLCertVerificationError'), results[6]

    header, lines, results = map_serve(
        default_policy, 'omit',
        ['add', leaf0_cert, leaf0_key, 'add', leaf1_cert, leaf1_key,
         'bind', '0', 'localhost', 'bind', '1', 'api.example.com'],
        [('py', 'localhost', {'alpn': ['http/1.1'], 'cafile': tmp_ca_cert, 'check_hostname': True}),
         ('py', 'api.example.com', {'alpn': ['http/1.1'], 'cafile': tmp_ca_cert, 'check_hostname': True}),
         ('py-fail', 'unknown.example.com', {'cafile': tmp_ca_cert, 'check_hostname': False}),
         ('py-fail', None, {'cafile': tmp_ca_cert, 'check_hostname': False})],
    )
    assert header == 'map 2 2 -1', header
    assert lines == [
        'session 1 1 0',
        'session 1 1 1',
        'session -4 0 -1',
        'session -4 0 -1',
    ], lines
    assert results[0][1][3] == fp0 and results[1][1][3] == fp1, results[:2]
    assert results[2][0] == 'py-fail' and results[3][0] == 'py-fail', results[2:]




    def make_intermediate_chain(stem, algorithm, cn, sans):
        issuer_key = os.path.join(tmp, f'{stem}-issuer.key')
        issuer_csr = os.path.join(tmp, f'{stem}-issuer.csr')
        issuer_cert = os.path.join(tmp, f'{stem}-issuer.pem')
        issuer_ext = os.path.join(tmp, f'{stem}-issuer.cnf')
        with open(issuer_ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n')
        subprocess.run(
            [OPENSSL_CLI, 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', issuer_key,
             '-out', issuer_csr, '-subj', f'/CN={stem} intermediate'],
            check=True, capture_output=True, timeout=10,
        )
        subprocess.run(
            [OPENSSL_CLI, 'x509', '-req', '-in', issuer_csr, '-CA', tmp_ca_cert,
             '-CAkey', tmp_ca_key, '-CAcreateserial', '-out', issuer_cert,
             '-days', '1', '-extfile', issuer_ext],
            check=True, capture_output=True, timeout=10,
        )
        l_key = os.path.join(tmp, f'{stem}.key')
        l_csr = os.path.join(tmp, f'{stem}.csr')
        l_cert = os.path.join(tmp, f'{stem}.pem')
        l_ext = os.path.join(tmp, f'{stem}.cnf')
        if algorithm == 'rsa':
            key_args = ['-newkey', 'rsa:2048']
        else:
            key_args = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256']
        subprocess.run(
            [OPENSSL_CLI, 'req', *key_args, '-nodes', '-keyout', l_key, '-out', l_csr,
             '-subj', f'/CN={cn}'],
            check=True, capture_output=True, timeout=10,
        )
        with open(l_ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=critical,CA:FALSE\n')
            f.write('keyUsage=critical,digitalSignature,keyEncipherment\n')
            f.write('extendedKeyUsage=serverAuth\n')
            f.write(f'subjectAltName={sans}\n')
        subprocess.run(
            [OPENSSL_CLI, 'x509', '-req', '-in', l_csr, '-CA', issuer_cert,
             '-CAkey', issuer_key, '-CAcreateserial', '-out', l_cert,
             '-days', '1', '-extfile', l_ext],
            check=True, capture_output=True, timeout=10,
        )
        chain = os.path.join(tmp, f'{stem}-chain.pem')
        with open(chain, 'wb') as f, open(l_cert, 'rb') as leaf_file, open(issuer_cert, 'rb') as issuer_file:
            f.write(leaf_file.read())
            f.write(issuer_file.read())
        der = subprocess.run(
            [OPENSSL_CLI, 'x509', '-in', l_cert, '-outform', 'DER'],
            check=True, capture_output=True, timeout=10,
        ).stdout
        return chain, l_key, hashlib.sha256(der).hexdigest()

    rsa_chain, rsa_key, rsa_fp = make_intermediate_chain(
        'set-rsa', 'rsa', 'localhost', 'DNS:localhost,DNS:alt.example.com')
    ec_chain, ec_key, ec_fp = make_intermediate_chain(
        'set-ec', 'ec', 'localhost', 'DNS:localhost,DNS:alt.example.com')
    assert rsa_fp != ec_fp
    default_policy = ('1.2', '1.2', 'omit', 'omit', 'omit', 'omit')
    dual_policy = ('1.2', '1.2',
                   'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256',
                   'omit', 'P-256', 'server')
    map_error(default_policy, 'omit',
              ['member', rsa_chain, rsa_key, 'alternate', '0', ec_chain, other_key,
               'bind', '0', 'localhost'],
              'map-error 1 0 1')
    map_error(default_policy, 'omit',
              ['member', rsa_chain, rsa_key, 'alternate', '0', os.path.join(tmp, 'missing-chain.pem'), ec_key,
               'bind', '0', 'localhost'],
              'map-error 1 0 1')
    map_error(default_policy, 'omit',
              ['member', rsa_chain, rsa_key, 'alternate', '0', leaf1_cert, leaf1_key,
               'bind', '0', 'localhost', 'alternate', '0', rsa_chain, rsa_key],
              'map-error 9 0 1')
    map_error(default_policy, 'omit',
              ['member', rsa_chain, rsa_key, 'alternate', '0', ec_chain, ec_key,
               'alternate', '0', rsa_chain, rsa_key],
              'map-error 9 0 2')
    map_error(default_policy, 'omit',
              ['member', rsa_chain, other_key],
              'map-error 1 0 0')

    def family_probe(suite, expected_fp):
        return ('py', 'localhost', {
            'alpn': ['http/1.1'], 'cafile': tmp_ca_cert, 'check_hostname': True,
            'ciphers': suite, 'tls_version': '1.2',
        }), expected_fp

    header, lines, results = map_serve(
        dual_policy, 'omit',
        ['member', rsa_chain, rsa_key, 'alternate', '0', ec_chain, ec_key,
         'bind', '0', 'localhost', 'bind', '0', 'alt.example.com'],
        [family_probe('ECDHE-RSA-AES128-GCM-SHA256', rsa_fp)[0],
         family_probe('ECDHE-ECDSA-AES128-GCM-SHA256', ec_fp)[0]],
    )
    assert header == 'map 1 2 -1', header
    assert results[0][1] == ('TLSv1.2', 'ECDHE-RSA-AES128-GCM-SHA256', 'http/1.1', rsa_fp), results[0]
    assert results[1][1] == ('TLSv1.2', 'ECDHE-ECDSA-AES128-GCM-SHA256', 'http/1.1', ec_fp), results[1]
    assert lines == ['session 1 1 0', 'session 1 1 0'], lines

    member_ca, member_ca_key = make_ca_identity(tmp, 'member-client-ca')
    member_cert, member_key = make_signed_client(tmp, 'member-client', member_ca, member_ca_key)
    member_probes = []
    for suite, expected_fp in (
        ('ECDHE-RSA-AES128-GCM-SHA256', rsa_fp),
        ('ECDHE-ECDSA-AES128-GCM-SHA256', ec_fp),
    ):
        probe, _ = family_probe(suite, expected_fp)
        member_probes.append((probe[0], probe[1], {**probe[2], 'client': (member_cert, member_key)}))
    member_header, member_lines, member_results = map_serve(
        dual_policy, 'omit',
        ['client-auth', member_ca, 'member', rsa_chain, rsa_key,
         'alternate', '0', ec_chain, ec_key, 'bind', '0', 'localhost'],
        member_probes,
    )
    assert member_header == 'map 1 1 -1'
    assert member_lines == ['session 1 1 0', 'session 1 1 0']
    assert [result[1][3] for result in member_results] == [rsa_fp, ec_fp]
    print('RSA and ECDSA identity members both verified the same client CA')

    max_map_verbs = []
    for index in range(8):
        max_map_verbs.extend(['add', rsa_chain, rsa_key])
    for index in range(16):
        max_map_verbs.extend(['bind', str(index // 2), f'alias-{index}.example.com'])
    max_probes = [('py', f'alias-{index}.example.com', {
        'alpn': ['http/1.1'], 'cafile': tmp_ca_cert, 'check_hostname': False,
    }) for index in range(16)]
    header, lines, results = map_serve(default_policy, 'omit', max_map_verbs, max_probes)
    assert header == 'map 8 16 -1', header
    assert [entry[1][3] for entry in results] == [rsa_fp] * 16, results
    assert lines == [f'session 1 1 {index // 2}' for index in range(16)], lines
    map_error(default_policy, 'omit',
              ['add', rsa_chain, rsa_key] * 9,
              'map-error 9 8 -1')
    map_error(default_policy, 'omit',
              ['add', rsa_chain, rsa_key, 'bind', '0', 'alias-0.example.com'] +
              sum((['bind', '0', f'alias-{index}.example.com'] for index in range(1, 17)), []),
              'map-error 9 16 -1')

    with Fixture(rsa_chain, rsa_key,
                 ['map-member-retry', ec_chain, ec_key, other_key]) as run:
        assert run.line() == 'member-retry-incomplete 0 9 0 1'
        assert run.line() == 'member-retry-failed 1 0 1'
        assert run.line() == 'member-retry-seal 0 1 0 1'
        assert run.line() == 'member-retry-corrected-incomplete 0 9 0 1'
        header = run.line()
        port = run.line()
        assert header == 'map 1 1 -1' and port.isdigit(), (header, port)
        rsa_obs = map_probe_ssl(port, 'localhost', alpn=['http/1.1'], cafile=tmp_ca_cert,
                                check_hostname=True, ciphers='ECDHE-RSA-AES128-GCM-SHA256',
                                tls_version='1.2')
        budget_line = run.line()
        assert budget_line == 'session-budget 0 retry', budget_line
        assert run.line() == 'session 1 1 0 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 secp256r1'
        ec_obs = map_probe_ssl(port, 'localhost', alpn=['http/1.1'], cafile=tmp_ca_cert,
                               check_hostname=True, ciphers='ECDHE-ECDSA-AES128-GCM-SHA256',
                               tls_version='1.2')
        budget_line = run.line()
        assert budget_line == 'session-budget 0 retry', budget_line
        assert run.line() == 'session 1 1 0 TLSv1.2 ECDHE-ECDSA-AES128-GCM-SHA256 secp256r1'
        assert rsa_obs == ('TLSv1.2', 'ECDHE-RSA-AES128-GCM-SHA256', 'http/1.1', rsa_fp), rsa_obs
        assert ec_obs == ('TLSv1.2', 'ECDHE-ECDSA-AES128-GCM-SHA256', 'http/1.1', ec_fp), ec_obs
        retained_header = run.line()
        retained_port = run.line()
        assert retained_header == 'map 1 1 -1' and retained_port.isdigit(), (retained_header, retained_port)
        retained_rsa = map_probe_ssl(retained_port, 'localhost', alpn=['http/1.1'], cafile=tmp_ca_cert,
                                     check_hostname=True, ciphers='ECDHE-RSA-AES128-GCM-SHA256',
                                     tls_version='1.2')
        retained_ec = map_probe_ssl(retained_port, 'localhost', alpn=['http/1.1'], cafile=tmp_ca_cert,
                                    check_hostname=True, ciphers='ECDHE-ECDSA-AES128-GCM-SHA256',
                                    tls_version='1.2')
        lines = run.rest()
        assert run.process.returncode == 0, (run.process.returncode, lines)
        assert retained_rsa == ('TLSv1.2', 'ECDHE-RSA-AES128-GCM-SHA256', 'http/1.1', rsa_fp), retained_rsa
        assert retained_ec == ('TLSv1.2', 'ECDHE-ECDSA-AES128-GCM-SHA256', 'http/1.1', ec_fp), retained_ec
        assert lines == [
            'session 1 1 0 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 secp256r1',
            'session 1 1 0 TLSv1.2 ECDHE-ECDSA-AES128-GCM-SHA256 secp256r1',
        ], lines


    header, lines, results = map_serve(
        dual_policy, 'omit',
        ['member', ec_chain, ec_key, 'alternate', '0', rsa_chain, rsa_key,
         'bind', '0', 'localhost'],
        [family_probe('ECDHE-RSA-AES128-GCM-SHA256', rsa_fp)[0],
         family_probe('ECDHE-ECDSA-AES128-GCM-SHA256', ec_fp)[0]],
    )
    assert results[0][1] == ('TLSv1.2', 'ECDHE-RSA-AES128-GCM-SHA256', 'http/1.1', rsa_fp), results[0]
    assert results[1][1] == ('TLSv1.2', 'ECDHE-ECDSA-AES128-GCM-SHA256', 'http/1.1', ec_fp), results[1]
    assert lines == ['session 1 1 0', 'session 1 1 0'], lines


    with Fixture(cert, key, ['map-retry', other_key]) as run:
        first_line = run.line()
        assert first_line == 'retry-first 0 1 1 -1', first_line
        header = run.line()
        port = run.line()
        assert header == 'map 2 2 1' and port.isdigit(), (header, port)
        for sni in ('localhost', 'api.example.com', 'unknown.example.com'):
            map_probe_ssl(port, sni)
        lines = run.rest()
        assert run.process.returncode == 0, (run.process.returncode, lines)
        assert lines == [
            'session 1 0 0',
            'session 1 0 1',
            'session 1 0 1',
        ], lines



    with Fixture(cert, key, ['map-shared']) as run:
        header = run.line()
        port = run.line()
        assert header == 'map 2 2 0' and port.isdigit(), (header, port)
        for sni in ('localhost', 'api.example.com'):
            map_probe_ssl(port, sni)
        lines = run.rest()
        assert run.process.returncode == 0, (run.process.returncode, lines)
        assert lines == [
            'session 1 0 0',
            'session 1 0 1',
        ], lines

print('provider listener certificate map passed')
