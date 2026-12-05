#!/usr/bin/env python3
"""Independent Python/OpenSSL client against the nonblocking provider fixture."""
import os
import socket
import ssl
import subprocess
import sys

fixture, directory = sys.argv[1:]
cert, key, ca = (os.path.join(directory, name) for name in ('server.pem', 'server.key', 'ca.pem'))

def start(certfile=cert, keyfile=key):
    proc = subprocess.Popen([fixture, certfile, keyfile], stdout=subprocess.PIPE, text=True)
    line = proc.stdout.readline().strip()
    return proc, line

def check(offer, expected, hostname='localhost', trust=True):
    proc, port = start()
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
    output = proc.communicate(timeout=6)[0].strip()
    assert proc.returncode == 0, (proc.returncode, output)
    status, selection = map(int, output.split())
    if expected == 'failure':
        assert client_error is not None, (offer, hostname)
        assert status == -4, output
    else:
        assert client_error is None, client_error
        assert status == 1 and selection == (1 if expected else 0), output

for offer in (['http/1.1'], ['h2', 'http/1.1'], ['http/1.1', 'h2']):
    check(offer, 'http/1.1')
for offer in (['h2'], ['unknown']):
    check(offer, 'failure')
# LibreSSL's Python binding may label alert 120 as "unknown error". Inspect the
# wire alert with the OpenSSL command-line client instead.
proc, port = start()
client = subprocess.run(['openssl', 's_client', '-connect', '127.0.0.1:' + port,
                         '-servername', 'localhost', '-CAfile', ca,
                         '-verify_return_error', '-alpn', 'h2', '-msg'],
                        input='', capture_output=True, text=True, timeout=6)
output = proc.communicate(timeout=6)[0]
assert client.returncode != 0 and any(x in (client.stdout + client.stderr).lower() for x in ('no application protocol', 'alert number 120')), (client.stdout, client.stderr)
assert output.startswith('-4 '), output
check(None, None)
check(None, 'failure', hostname='wrong.example')
check(None, 'failure', trust=False)
for certfile, keyfile in ((cert + '.missing', key), (cert, os.path.join(directory, 'ca.key'))):
    proc, line = start(certfile, keyfile)
    proc.wait(timeout=5)
    assert line == 'context-error' and proc.returncode == 3, (line, proc.returncode)
print('provider ALPN, verification and startup failures passed')
