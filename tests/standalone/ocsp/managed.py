import hashlib
import ast
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from updater import alive_pid, await_observation, ca_fixture, port, stop

sys.path.insert(0, str(Path(__file__).parent.parent / "acme"))
import activation

NAMES = ("one.acme.test", "two.acme.test", "three.acme.test")


def credentials(root, generation):
    target = root / generation
    target.mkdir()
    authorities = {}
    for name in NAMES:
        chain, key, ca, response = ca_fixture(root / f"{generation}-{name}", port(), name)
        shutil.copyfile(chain, target / f"{name}.crt")
        shutil.copyfile(key, target / f"{name}.key")
        (target / f"{name}.key").chmod(0o600)
        digest = hashlib.sha256(chain.read_bytes()).hexdigest()
        shutil.copyfile(response, root / "responses" / digest)
        authorities[name] = ca
    return authorities


def configure(root, target, tls_port, challenge_port, cap):
    hosts = "".join(
        f"""  {name}:
    listen:
      host: 127.0.0.1
      port: {tls_port}
      ssl:
        ocsp-update-interval: 10
        ocsp-max-failures: 1
        ocsp-update-cmd: ./fetch.py
    paths:
      /: {{file.dir: ./public}}
""" for name in NAMES)
    target.write_text(f"""num-ocsp-updaters: {cap}
max-connections: 8
acme:
  email: tls-admin@example.test
  accept-tos: YES
  loader: ./loader.py
  state-dir: ./state
  challenge-port: {challenge_port}
hosts:
{hosts}""")


# Guest-runtime handles are not service-owned descriptors. Measure them in a
# separate clean Python exec, rather than relaxing the helper's descriptor
# contract when running Linux x86_64 under Docker Desktop Rosetta.
DESCRIPTOR_SNAPSHOT = """def descriptor_identity(descriptor):
    information = os.fstat(descriptor)
    return (os.readlink('/proc/self/fd/' + str(descriptor)),
            fcntl.fcntl(descriptor, fcntl.F_GETFD),
            fcntl.fcntl(descriptor, fcntl.F_GETFL),
            information.st_dev, information.st_ino)
"""


def translator_descriptors():
    if not sys.platform.startswith("linux"):
        return {}
    code = "import os, fcntl\n" + DESCRIPTOR_SNAPSHOT + """
descriptors = {}
for descriptor in range(3, 1024):
    try:
        descriptors[descriptor] = descriptor_identity(descriptor)
    except OSError:
        continue
print(repr(descriptors))
"""
    observed = ast.literal_eval(subprocess.check_output([sys.executable, "-c", code],
                                                        text=True, close_fds=True))
    if not observed:
        return {}
    targets = {identity[0] for identity in observed.values()}
    rosetta = "/run/rosetta/rosetta"
    assert rosetta in targets and targets <= {os.path.realpath(sys.executable), rosetta}, observed
    print(f"OCSP helper control: isolated translated Python handles {observed}", flush=True)
    return observed


def helper(root):
    path = root / "fetch.py"
    path.write_text(f"""#!{sys.executable}
import hashlib, pathlib, sys, time, os, fcntl
{DESCRIPTOR_SNAPSHOT}
translated = {translator_descriptors()!r}
assert len(sys.argv) == 1
assert os.getuid() == os.geteuid() == {os.geteuid()}
for descriptor in range(3, 1024):
    try:
        fcntl.fcntl(descriptor, fcntl.F_GETFD)
    except OSError:
        continue
    if descriptor in translated and descriptor_identity(descriptor) == translated[descriptor]:
        continue
    raise RuntimeError(f'unexpected inherited descriptor {{descriptor}}')
root=pathlib.Path({str(root)!r})
data=sys.stdin.buffer.read()
assert b'PRIVATE KEY' not in data
digest=hashlib.sha256(data).hexdigest()
assert (root/'responses'/digest).exists()
pid=os.getpid()
(root/f'start.{{pid}}').write_text(digest)
while not (root/f'release.{{pid}}').exists():
    time.sleep(.02)
sys.stdout.buffer.write((root/'responses'/digest).read_bytes())
""")
    path.chmod(0o700)


def started(root):
    return {int(path.suffix[1:]) for path in root.glob("start.*")}


def running(root):
    return {pid for pid in started(root) if alive_pid(pid)}


def wait_for_jobs(root, cap, initial=None, seconds=12):
    initial = set(initial or ())
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        live = running(root)
        if len(live) == cap and not (live & initial):
            return live
        time.sleep(.025)
    raise AssertionError((cap, initial, running(root), started(root)))


def release(root, pid):
    (root / f"release.{pid}").touch()


def verify_all(tls_port, cas, expected):
    for name, ca in cas.items():
        await_observation(tls_port, ca, expected, name=name)


def run(binary, root):
    (root / "responses").mkdir()
    first = credentials(root, "first")
    second = credentials(root, "second")
    activation.NAMES = NAMES
    activation.loader_script(root)
    helper(root)
    public = root / "public"
    public.mkdir()
    (public / "index.html").write_text("managed OCSP fixture\n")
    tls_port, challenge_port = port(), port()
    config = root / "site.yaml"
    configure(root, config, tls_port, challenge_port, 2)
    log_path = root / "managed.log"
    with log_path.open("wb") as log:
        master = subprocess.Popen([binary, "-m", "master", "-c", str(config)], stdout=log, stderr=log)
        try:
            activation.eventually(lambda: (root / "loader-pid").exists())
            (root / "command").write_text("first")
            old = wait_for_jobs(root, 2)
            assert len(started(root)) == 2
            verify_all(tls_port, first, False)
            configure(root, config, tls_port, challenge_port, 1)
            master.send_signal(signal.SIGHUP)
            current = wait_for_jobs(root, 1, old)
            assert not any(alive_pid(pid) for pid in old)
            for pid in old:
                release(root, pid)

            completed = set()
            for _ in NAMES:
                assert len(running(root)) == 1
                pid = next(iter(current))
                digest = (root / f"start.{pid}").read_text()
                assert digest not in completed
                completed.add(digest)
                release(root, pid)
                deadline = time.monotonic() + 5
                while alive_pid(pid) and time.monotonic() < deadline:
                    time.sleep(.02)
                assert not alive_pid(pid)
                if len(completed) < len(NAMES):
                    current = wait_for_jobs(root, 1)
            assert len(completed) == 3
            verify_all(tls_port, first, True)

            old_refresh = wait_for_jobs(root, 1, seconds=15)
            (root / "command").write_text("second")
            verify_all(tls_port, second, False)
            replacement = wait_for_jobs(root, 1, old_refresh)
            assert not any(alive_pid(pid) for pid in old_refresh)
            for pid in old_refresh:
                release(root, pid)
            verify_all(tls_port, second, False)
            assert len(replacement) == 1
            print("OCSP ACME activation: cap 2 -> 1 with queued identities; old jobs reaped; changed leaf status unavailable")
        finally:
            for pid in started(root):
                release(root, pid)
            stop(master)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="silly-ocsp-managed-", dir="/tmp") as directory:
        root = Path(directory)
        try:
            run(os.path.abspath(sys.argv[1]), root)
        except Exception:
            log_path = root / "managed.log"
            if log_path.exists():
                print(log_path.read_text(errors="replace"), file=sys.stderr)
            raise
