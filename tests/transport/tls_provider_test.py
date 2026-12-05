#!/usr/bin/env python3
"""Independent Python/OpenSSL client against the nonblocking provider fixture.

Python's LibreSSL binding cannot negotiate TLS 1.3, so the TLS 1.3 cases use the
independent C client built beside this test. Every fixture process is bounded and
reaped, so a regression fails with a one-line assertion instead of a hang.
"""
import os
import select
import socket
import ssl
import subprocess
import sys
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
    assert observed[0] == 'ok' and observed[1] == 'TLSv1.3', lines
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


def policy_error(minimum, maximum, expected, certfile=cert, keyfile=key):
    with Fixture(certfile, keyfile, (minimum, maximum)) as run:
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
accepted('1.2', 'omit', 'TLSv1.2', ssl.TLSVersion.TLSv1_2)
accepted('omit', '1.2', 'TLSv1.2', ssl.TLSVersion.TLSv1_2)
accepted('1.2', '1.3', 'TLSv1.2', ssl.TLSVersion.TLSv1_2)
accepted('1.2', 'omit', 'TLSv1.2', ssl.TLSVersion.TLSv1_2, offer=['http/1.1'])
accepted_by_c('1.3', 'omit')
accepted_by_c('1.3', '1.3')
accepted_by_c('omit', 'omit')
rejected_by_python('1.3', '1.3', ssl.TLSVersion.TLSv1_2)
rejected_by_python('1.3', 'omit', ssl.TLSVersion.TLSv1_2)
rejected_by_c('omit', '1.2', ('--min', '1.3'))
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
print('provider ALPN, verification and startup failures passed')
print('provider policy bounds, publication and startup diagnostics passed')
