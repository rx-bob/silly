"""Exercise the custom loader's argv, stdin lifetime and private update channel."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        args_log = root / "invocations"
        eof = root / "eof"
        helper = root / "custom loader"
        helper.write_text(f"""#!{sys.executable}
import json, os, signal, subprocess, sys
from pathlib import Path

with Path({str(args_log)!r}).open('a') as log:
    flags = os.umask(0o077)
    log.write(json.dumps([sys.argv[1:], os.environ.get('SILLY_ACME_DIRECTORY_URL'),
        os.environ.get('SILLY_ACME_DIRECTORY_CA_FILE'), flags]) + '\\n')
if sys.argv[1:] != ['--check']:
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdin=subprocess.DEVNULL)
    Path({str(root / 'child.pid')!r}).write_text(str(child.pid))
    print('diagnostic should remain private', file=sys.stderr)
    os.kill(int(sys.argv[2]), signal.SIGHUP)
    assert not sys.stdin.buffer.read(1)
    Path({str(eof)!r}).touch()
""")
        helper.chmod(0o700)
        conf = {"acme": {"email": "operator@acme.test", "accept-tos": "YES", "loader": str(helper),
                         "directory-url": "https://127.0.0.1:14000/dir", "directory-ca-file": "private-ca.pem"},
                "hosts": {n: {"listen": {"port": 8443, "ssl": {}}, "paths": {"/": {"file.dir": "."}}}
                          for n in ("one.acme.test", "two.acme.test")}}
        path = root / "site.json"
        path.write_text(json.dumps(conf))
        work = root / "CA account"
        public = work / "webroot/.well-known/acme-challenge"
        public.mkdir(parents=True)
        token = public / ("A" * 22)
        other = public / ("B" * 22)
        account_key = work / "account.key"
        for file in (token, other, account_key):
            file.write_text("".join([token.name, ".", "X" * 43]))
            file.chmod(0o600)
        subprocess.run([binary, "--publish-tokens", public], check=True)
        assert token.stat().st_mode & 0o777 == 0o644
        assert other.stat().st_mode & 0o777 == 0o600
        assert account_key.stat().st_mode & 0o777 == 0o600
        control, child = socket.socketpair()
        with control, child, subprocess.Popen([binary, str(path), str(work)], stdin=child,
                                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
            child.close()
            try:
                control.settimeout(8)
                assert control.recv(1) == b"N"
                rows = [json.loads(line) for line in args_log.read_text().splitlines()]
                assert rows[0][0] == ["--check"]
                assert rows[1][0] == ["--pid", str(proc.pid), "--directory", str(work), "--email",
                                      "operator@acme.test", "one.acme.test", "two.acme.test"]
                for _, directory, trust, mask in rows:
                    assert directory == conf["acme"]["directory-url"] and trust == str(root / "private-ca.pem")
                    assert mask == 0o077
                control.shutdown(socket.SHUT_RDWR)
                assert proc.wait(5) == 0
                assert eof.exists() and not token.exists()
                assert b"diagnostic should remain private" not in proc.stderr.read()
                pid = int((root / "child.pid").read_text())
                for _ in range(100):
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.02)
                else:
                    raise AssertionError("loader descendant survived supervisor EOF")
            finally:
                if proc.poll() is None:
                    proc.kill()
        print("Custom loader --check, exact argv, scoped CA trust, SIGHUP, private umask and EOF passed")


if __name__ == "__main__":
    main()
