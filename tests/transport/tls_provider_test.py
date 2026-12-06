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
    # The client offers its default range, so the negotiated version follows the
    # provider: a TLS 1.2-only build can never answer TLSv1.3.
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
    # Every caller gates this on a TLS 1.3 provider, and the client asks for 1.3.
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
        # Compare the first line before draining: a fixture that publishes must
        # fail here with the line mismatch, not after a read timeout.
        line = run.line()
        assert line == expected, (line, expected)
        lines = run.rest()
        code = run.process.returncode
    assert code == 3, (code, line, lines)
    assert lines == [], lines
    return line


for offer in (['http/1.1'], ['h2', 'http/1.1'], ['http/1.1', 'h2']):
    check(offer, 'http/1.1')
for offer in (['h2'], ['unknown']):
    check(offer, 'failure')
# LibreSSL's Python binding may label alert 120 as "unknown error". Inspect the
# wire alert with the OpenSSL command-line client instead.
with Fixture() as run:
    port = run.line()
    s_client = subprocess.run(['openssl', 's_client', '-connect', '127.0.0.1:' + port,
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

# Minimum-only, maximum-only, equal bounds and the omitted default are all
# accepted with inclusive endpoints. The restricted client proves the bound.
# Every case that needs a TLS 1.3 floor, ceiling or suite is gated on the linked
# provider: a TLS 1.2-only build must report the version field instead.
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
# Reversed bounds fail before the fixture binds; the version field is named and
# version bounds are not list entries.
policy_error('1.3', '1.2', 'policy-error 2 -1')
# Raw codes reach the provider's own range validation, and unrecognised fixture
# arguments are reported separately so they cannot be mistaken for a rejection.
policy_error('code:3', 'omit', 'policy-error 2 -1')
policy_error('omit', 'code:9', 'policy-error 2 -1')
policy_error('banana', 'omit', 'fixture-argument')
policy_error('1.1', 'omit', 'fixture-argument')
# A mismatched key is a credential diagnostic that reveals no path or key text.
# The path and key-material assertions are belt-and-braces: the fixture formats
# the diagnostic from two integers, so they can only fail if a path leaks.
diagnostic = policy_error('omit', 'omit', 'policy-error 1 -1', cert, os.path.join(directory, 'ca.key'))
assert cert not in diagnostic and key not in diagnostic and ca not in diagnostic, diagnostic
with open(key, 'rb') as material:
    assert b'PRIVATE KEY' not in diagnostic.encode(), diagnostic
# The key pair is checked last, after every supplied list and the preference. An
# empty chain slice is its own credential diagnostic, and it cannot mask a list:
# the same unusable chain still reports the list's field, its index for a typo
# after a known name, and -1 for a list the provider refuses wholesale.
policy_error('omit', 'omit', 'policy-error 1 -1', '')
policy_error('omit', 'omit', 'policy-error 3 1', '', lists=('ECDHE-RSA-AES128-GCM-SHA256:NOT-A-CIPHER',))
policy_error('omit', 'omit', 'policy-error 3 -1', '', lists=('NOT-A-CIPHER',))

# Configured suites are exact per generation: a client pinned to the configured
# suite negotiates it, and a client pinned to another supported suite of the
# same generation does not.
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
# Startup diagnostics: the first invalid entry is named by index; a list that
# names no suite of its generation, an expression, an explicit empty list, a
# selector and a list excluded by the bounds each fail preparation.
policy_error('omit', 'omit', 'policy-error 3 1', lists=(f'{SUITE12}:NOT-A-CIPHER', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 0', lists=(f'NOT-A-CIPHER:{SUITE12}', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=(SUITE13, 'omit'))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=('omit', SUITE12))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=('-AES128-SHA', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=('', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 -1', lists=('omit', ''))
policy_error('omit', 'omit', 'policy-error 3 0', lists=('HIGH', 'omit'))
# A separator inside an entry is a syntax failure at that entry; the native
# setter treats both bytes as separators and the membership scan then names the
# whole entry, so the direct path agrees with the Goose stage.
policy_error('omit', 'omit', 'policy-error 3 0', lists=('AES128,AES256', 'omit'))
policy_error('omit', 'omit', 'policy-error 3 1', lists=(f'{SUITE12}:AES128 SHA256', 'omit'))
if provider_max == 2:
    policy_error('1.3', 'omit', 'policy-error 3 -1', lists=(SUITE12, 'omit'))
else:
    policy_error('1.3', 'omit', 'policy-error 2 -1', lists=(SUITE12, 'omit'))
policy_error('omit', '1.2', 'policy-error 3 -1', lists=('omit', SUITE13))
# An optional provider-specific suite is asserted only when the linked library
# really configures it and offers TLS 1.3 at all; otherwise the same name must
# be refused, not accepted.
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
# Groups are one ordered, context-wide setting with exact provider names. The
# independent client offers exactly one group, so a configured list that omits
# it cannot complete a handshake however the list is ordered, and a list that
# contains it negotiates it.
assert group_supported('X25519') and group_supported('secp256r1'), 'linked provider lost a required group'
accepted_group('X25519', 'X25519', 'x25519')
accepted_group('X25519:secp256r1', 'secp256r1', 'secp256r1')
accepted_group('x25519', 'X25519', 'x25519')
accepted_group('P-256', 'P-256', 'secp256r1')
rejected_group('X25519', 'secp256r1')
rejected_group('X25519', 'P-256')
rejected_group('secp256r1', 'X25519')
# Between two groups both sides accept, the peer's order decides: the provider
# reports the first group the client offered that the context configures, so a
# configured order alone cannot force a group.
accepted_group('X25519:secp256r1', 'secp256r1:X25519', 'secp256r1')
accepted_group('X25519:secp256r1', 'X25519:secp256r1', 'x25519')
accepted_group('secp256r1:X25519', 'X25519:secp256r1', 'x25519')
# Group startup diagnostics: the first name the linked provider does not
# implement is named by index, and an explicit empty list carries no index.
policy_error('omit', 'omit', 'policy-error 4 1', lists=('omit', 'omit', 'X25519:NOT-A-GROUP'))
policy_error('omit', 'omit', 'policy-error 4 0', lists=('omit', 'omit', 'NOT-A-GROUP:X25519'))
policy_error('omit', 'omit', 'policy-error 4 1', lists=('omit', 'omit', 'X25519:secp256r1,ffdhe2048'))
policy_error('omit', 'omit', 'policy-error 4 -1', lists=('omit', 'omit', ''))
# Expression prefixes are rejected by the Goose syntax stage at index 0 before
# native assembly. The native builder resolves the prefixed bytes as a name and
# reports the same index, so the direct path agrees on the index while only the
# Goose stage refuses the class itself; an accepted prefix would leave the whole
# list applied.
for prefix in ('?', '*', '-', '+', '!', '@', '='):
    policy_error('omit', 'omit', 'policy-error 4 0', lists=('omit', 'omit', f'{prefix}X25519'))
# A hybrid group is an optional capability: assert it only when the linked
# library exposes it, and require the diagnostic otherwise. Resolution asks the
# provider, so a TLS 1.2-only build still prepares the name; only a TLS 1.3
# provider can negotiate it.
if not group_supported('X25519MLKEM768'):
    policy_error('omit', 'omit', 'policy-error 4 0', lists=('omit', 'omit', 'X25519MLKEM768'))
    print('optional hybrid group absent from the linked provider and refused')
elif provider_max == 2:
    accepted_group('X25519MLKEM768', 'X25519MLKEM768', 'X25519MLKEM768')
    accepted_group('X25519:X25519MLKEM768', 'X25519MLKEM768', 'X25519MLKEM768')
    # The peer-order rule covers the hybrid group too.
    accepted_group('X25519MLKEM768:secp256r1', 'secp256r1:X25519MLKEM768', 'secp256r1')
    accepted_group('secp256r1:X25519MLKEM768', 'X25519MLKEM768:secp256r1', 'X25519MLKEM768')
    print('optional hybrid group X25519MLKEM768 negotiated')
else:
    with Fixture(policy=group_policy('X25519MLKEM768')) as run:
        port = run.line()
        assert port.isdigit(), port
    print('optional hybrid group X25519MLKEM768 prepared but not negotiable below TLS 1.3')

# Cipher selection preference. Each mode is exercised with two mutually supported
# suites of one generation and one authentication type, offered in opposite
# orders, so certificate selection cannot explain which suite is negotiated.
# Python's LibreSSL binding cannot order its offers, so the independent C client
# supplies both orders.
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
# A server preference selects the server's first compatible suite, a client
# preference the client's first, and the provider default follows the client's
# order on this provider, so an omitted preference matches an explicit one.
version, suite, bit = preference_offer('1.2', '1.2', SERVER12, 'omit', 'server', CLIENT12_ARGS)
assert (version, suite, bit) == ('TLSv1.2', SUITE12, 1), (version, suite, bit)
version, suite, bit = preference_offer('1.2', '1.2', SERVER12, 'omit', 'client', CLIENT12_ARGS)
assert (version, suite, bit) == ('TLSv1.2', SUITE12_OTHER, 0), (version, suite, bit)
version, suite, bit = preference_offer('1.2', '1.2', SERVER12, 'omit', 'provider', CLIENT12_ARGS)
assert (suite, bit) == (SUITE12_OTHER, provider_bit), (suite, bit, provider_bit)
version, suite, bit = preference_offer('1.2', '1.2', SERVER12, 'omit', 'omit', CLIENT12_ARGS)
assert (suite, bit) == (SUITE12_OTHER, provider_bit), (suite, bit, provider_bit)
# The same two modes through the Python client, which orders its TLS 1.2 offers
# with set_ciphers: the server's list decides under a server preference and the
# client's under a client preference.
selected, bit = python_preference12(SERVER12, 'server', CLIENT12)
assert (selected, bit) == (SUITE12, 1), (selected, bit)
selected, bit = python_preference12(SERVER12, 'client', CLIENT12)
assert (selected, bit) == (SUITE12_OTHER, 0), (selected, bit)
# Reversing the server's own order moves the server-preference result with it,
# which proves the configured order is what decides and not the suite names.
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
# An omitted preference produces the same outcome as the legacy context for the
# same offer and the same (inherited) suite configuration.
with Fixture() as run:
    port = run.line()
    assert port.isdigit(), port
    legacy = subprocess.run([policy_client, port, 'localhost', ca],
                            capture_output=True, text=True, timeout=10)
    legacy_lines = run.rest()
    legacy_code = run.process.returncode
# The legacy two-argument context prints no negotiated line, so it reports the
# status and the inherited bounds only.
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
# An explicit server preference still publishes with inherited suite lists.
version, suite, bit = preference_offer('omit', 'omit', 'omit', 'omit', 'server', ())
assert bit == 1 and suite != 'none', (version, suite, bit)
# Startup diagnostics: a preference code outside 0-2 is its own field with no
# list index, and version, cipher and group diagnostics still take precedence.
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
                  ciphers=None, tls_version=None):
    if cafile is not None:
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = check_hostname
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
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
        ['openssl', 'genrsa', '-out', other_key, '2048'],
        check=True, capture_output=True, timeout=10,
    )
    subprocess.run(
        ['openssl', 'req', '-newkey', 'rsa:2048', '-nodes',
         '-keyout', alt_key, '-out', alt_csr, '-subj', '/CN=localhost'],
        check=True, capture_output=True, timeout=10,
    )
    with open(alt_ext, 'w', encoding='utf-8') as f:
        f.write('subjectAltName=DNS:localhost,DNS:api.example.com,DNS:alt.example.com\n')
    subprocess.run(
        ['openssl', 'x509', '-req', '-in', alt_csr, '-CA', ca,
         '-CAkey', os.path.join(directory, 'ca.key') if os.path.exists(os.path.join(directory, 'ca.key')) else alt_key,
         '-CAcreateserial', '-out', alt_cert, '-days', '1', '-extfile', alt_ext],
        capture_output=True, timeout=10,
    )
    if not os.path.exists(alt_cert):
        # Fallback to self-signed if ca.key is not in directory.
        subprocess.run(
            ['openssl', 'x509', '-req', '-in', alt_csr, '-signkey', alt_key,
             '-out', alt_cert, '-days', '1', '-extfile', alt_ext],
            check=True, capture_output=True, timeout=10,
        )

    default_policy = ('omit', 'omit', 'omit', 'omit', 'omit', 'omit')

    # Duplicate exact and normalized names report field 8 and the earlier binding.
    # When binding index 1 targets certificate 0, a duplicate at binding index 2
    # must report detail=1 (the earlier binding index), not 0 (the certificate).
    map_error(default_policy, 'omit',
              ['add', cert, key, 'bind', '0', 'api.example.com', 'bind', '0', 'api.example.com'],
              'map-error 8 -1 0')
    map_error(default_policy, 'omit',
              ['add', cert, key, 'add', cert, key,
               'bind', '1', 'one.example.com', 'bind', '0', 'API.Example.COM.',
               'bind', '1', 'api.example.com'],
              'map-error 8 -1 1')

    # Unusable SNI keys (empty, dot, wildcard, numeric TLD, hyphen edges, non-ASCII).
    for bad_name in ('', '.', '*.example.com', '127.0.0.1', 'example.123',
                     '-bad.example.com', 'bad-.example.com', 'ex\u00e4mple.com'):
        map_error(default_policy, 'omit',
                  ['add', cert, key, 'bind', '0', bad_name],
                  'map-error 7 -1 -1')

    # Absent certificate file and mismatched key in the second pair identify index 1.
    map_error(default_policy, 'omit',
              ['add', cert, key, 'add', os.path.join(tmp, 'missing.pem'), key,
               'bind', '0', 'localhost', 'bind', '1', 'api.example.com'],
              'map-error 1 1 -1')
    map_error(default_policy, 'omit',
              ['add', cert, key, 'add', cert, other_key,
               'bind', '0', 'localhost', 'bind', '1', 'api.example.com'],
              'map-error 1 1 -1')

    # Unbound certificate, out-of-range binding target, and out-of-range default at seal.
    map_error(default_policy, 'omit',
              ['add', cert, key, 'add', alt_cert, alt_key, 'bind', '0', 'localhost'],
              'map-error 9 1 -1')
    map_error(default_policy, 'omit',
              ['add', cert, key, 'bind', '0', 'localhost', 'bind', '5', 'api.example.com'],
              'map-error 9 5 -1')
    map_error(default_policy, '1',
              ['add', cert, key, 'bind', '0', 'localhost'],
              'map-error 9 1 -1')

    # Retry after partial/failed setup with valid credentials succeeds and retains
    # configured TLS versions, suites, preference, and ALPN across credential changes.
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

    # Without an explicit default, missing or unknown SNI fails the TLS handshake.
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

    # Peer-visible certificate selection with a temporary test CA and two
    # distinct leaf certificates on one socket address.
    tmp_ca_key = os.path.join(tmp, 'tmp_ca.key')
    tmp_ca_cert = os.path.join(tmp, 'tmp_ca.pem')
    subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
         '-keyout', tmp_ca_key, '-out', tmp_ca_cert, '-days', '1', '-subj', '/CN=SillyTestCA'],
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
            ['openssl', 'x509', '-req', '-in', l_csr, '-CA', tmp_ca_cert, '-CAkey', tmp_ca_key,
             '-CAcreateserial', '-out', l_cert, '-days', '1', '-extfile', l_ext],
            check=True, capture_output=True, timeout=10,
        )
        der = subprocess.run(
            ['openssl', 'x509', '-in', l_cert, '-outform', 'DER'],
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

    # One explicit SNI set carries independent RSA and EC slots. Each chain
    # has its own intermediate; clients trust only the root and constrain TLS
    # 1.2 to the matching authentication family.
    def make_intermediate_chain(stem, algorithm, cn, sans):
        issuer_key = os.path.join(tmp, f'{stem}-issuer.key')
        issuer_csr = os.path.join(tmp, f'{stem}-issuer.csr')
        issuer_cert = os.path.join(tmp, f'{stem}-issuer.pem')
        issuer_ext = os.path.join(tmp, f'{stem}-issuer.cnf')
        with open(issuer_ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n')
        subprocess.run(
            ['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', issuer_key,
             '-out', issuer_csr, '-subj', f'/CN={stem} intermediate'],
            check=True, capture_output=True, timeout=10,
        )
        subprocess.run(
            ['openssl', 'x509', '-req', '-in', issuer_csr, '-CA', tmp_ca_cert,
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
            ['openssl', 'req', *key_args, '-nodes', '-keyout', l_key, '-out', l_csr,
             '-subj', f'/CN={cn}'],
            check=True, capture_output=True, timeout=10,
        )
        with open(l_ext, 'w', encoding='utf-8') as f:
            f.write('basicConstraints=critical,CA:FALSE\n')
            f.write('keyUsage=critical,digitalSignature,keyEncipherment\n')
            f.write('extendedKeyUsage=serverAuth\n')
            f.write(f'subjectAltName={sans}\n')
        subprocess.run(
            ['openssl', 'x509', '-req', '-in', l_csr, '-CA', issuer_cert,
             '-CAkey', issuer_key, '-CAcreateserial', '-out', l_cert,
             '-days', '1', '-extfile', l_ext],
            check=True, capture_output=True, timeout=10,
        )
        chain = os.path.join(tmp, f'{stem}-chain.pem')
        with open(chain, 'wb') as f, open(l_cert, 'rb') as leaf_file, open(issuer_cert, 'rb') as issuer_file:
            f.write(leaf_file.read())
            f.write(issuer_file.read())
        der = subprocess.run(
            ['openssl', 'x509', '-in', l_cert, '-outform', 'DER'],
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

    # Outer map limits remain unchanged: all eight set slots and sixteen name
    # slots work, while the next insertion reports the overflowing index.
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

    # Reverse credential order preserves both family slots and their chains.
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

    # Partial setup failure followed by a valid retry in the same process.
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

    # Teardown with shared credentials: release original published handle while
    # a retained reference stays alive, serve connections, then release the last.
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
