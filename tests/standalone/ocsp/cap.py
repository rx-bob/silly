"""Measure the lifetime of real updater children across three prepared leaves."""
import os
from pathlib import Path
import sys
import tempfile
import time
import subprocess
from updater import ca_fixture, port, stop


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def run_case(fixture, root, cap, credentials):
    root.mkdir()
    helper = root / "fetch"
    helper.write_text(f"""#!{sys.executable}
import pathlib,os,sys,time,fcntl
root=pathlib.Path({str(root)!r})
data=sys.stdin.buffer.read()
assert b'PRIVATE KEY' not in data
assert len(sys.argv)==1
assert os.getuid()==os.geteuid()
for descriptor in range(3,1024):
    try:
        fcntl.fcntl(descriptor,fcntl.F_GETFD)
    except OSError:
        continue
    raise RuntimeError(f'inherited descriptor {{descriptor}}')
pid=os.getpid()
(root/f'start.{{pid}}').write_bytes(data)
while not (root/f'release.{{pid}}').exists():
    time.sleep(.02)
sys.exit(75)
""")
    helper.chmod(0o755)
    done = root / "done"
    argv = [fixture, str(cap), str(helper), str(done), *map(str, credentials)]
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    observed = set()
    released = set()
    high_water = 0
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            started = {int(path.suffix[1:]) for path in root.glob("start.*")}
            observed |= started
            running = {pid for pid in observed if alive(pid)}
            high_water = max(high_water, len(running))
            assert len(running) <= cap, (cap, running)
            if len(observed) >= cap and len(running) == cap:
                chosen = max(running - released, default=None)
                if chosen is not None:
                    (root / f"release.{chosen}").touch()
                    released.add(chosen)
            if len(observed) == 3:
                for pid in observed:
                    (root / f"release.{pid}").touch()
                if not running:
                    break
            assert child.poll() is None
            time.sleep(0.025)
        assert len(observed) == 3 and high_water == cap, (observed, high_water)
        assert len({(root / f"start.{pid}").read_bytes() for pid in observed}) == 3
        done.touch()
        stdout, stderr = child.communicate(timeout=10)
        assert child.returncode == 0, (stdout, stderr)
        assert all(not alive(pid) for pid in observed)
    finally:
        for pid in observed:
            (root / f"release.{pid}").touch()
        done.touch()
        stop(child)


def main(fixture):
    with tempfile.TemporaryDirectory(prefix="silly-ocsp-cap-", dir="/tmp") as temp:
        base = Path(temp)
        credentials = []
        for index in range(3):
            chain, key, _, _ = ca_fixture(base / f"ca{index}", port(), f"site{index}.test")
            credentials.extend([chain, key])
        for cap in (1, 2):
            run_case(fixture, base / f"cap{cap}", cap, credentials)
        print("OCSP updater permits: three distinct leaves, verified child lifetimes, caps 1 and 2")


if __name__ == "__main__":
    main(os.path.abspath(sys.argv[1]))
