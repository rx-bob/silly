"""Installed release phase gate; pass independently trusted archive digests."""
import argparse
import hashlib
import http.client
import os
from pathlib import Path
import resource
import signal
import socket
import shutil
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).parent.parent / "process"))
from reload import children, get, wait_for

HOSTS = ("a.test", "b.test")
LIMIT = 256
DEADLINE = 40


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def image(pid):
    if sys.platform.startswith("linux"):
        # The executable mapping also identifies the native guest image when a
        # Linux runtime is executing under an architecture translator.
        rows = Path(f"/proc/{pid}/maps").read_text().splitlines()
        return {int(row.split()[4]) for row in rows if row.split()[1] == "r-xp"}
    output = subprocess.check_output(["lsof", "-a", "-p", str(pid), "-d", "txt", "-Fi"],
                                     text=True)
    return {int(line[1:]) for line in output.splitlines() if line.startswith("i")}


def uses_image(pid, inode):
    observed = image(pid)
    return inode in observed if isinstance(observed, set) else observed == inode


def install(release, prefix, env):
    subprocess.run(["sh", str(release / "install.sh"), "--prefix", str(prefix)],
                   check=True, env=env, timeout=30)
    entry = prefix / "bin/silly-server"
    assert digest(entry) == digest(release / "silly-server")
    print("selected", subprocess.check_output([entry, "--version"], env=env, text=True).strip(),
          "sha256", digest(entry), flush=True)
    return entry


def unpack(archive, expected, destination):
    assert digest(archive) == expected, "trusted archive digest mismatch"
    destination.mkdir()
    subprocess.run(["tar", "-xf", archive, "-C", destination], check=True)
    matches = list(destination.rglob("install.sh"))
    assert len(matches) == 1
    return matches[0].parent


def limits():
    resource.setrlimit(resource.RLIMIT_NOFILE, (LIMIT, LIMIT))
    assert resource.getrlimit(resource.RLIMIT_NOFILE) == (LIMIT, LIMIT)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def listener_identity(pid, port):
    if sys.platform.startswith("linux"):
        records = Path(f"/proc/{pid}/net/tcp").read_text().splitlines()[1:]
        inodes = {row.split()[9] for row in records if row.split()[1].endswith(f":{port:04X}")
                  and row.split()[3] == "0A"}
        owned = {os.readlink(fd) for fd in Path(f"/proc/{pid}/fd").iterdir()}
        matches = {inode for inode in inodes if f"socket:[{inode}]" in owned}
        assert len(matches) == 1, (inodes, owned)
        return matches
    output = subprocess.check_output(["lsof", "-a", "-p", str(pid), "-iTCP:" + str(port),
                                      "-sTCP:LISTEN", "-Fd"], text=True)
    devices = {line for line in output.splitlines() if line.startswith("d")}
    assert devices, output
    return devices


def example_acceptance(release, entry, root, env):
    site = root / "example-site"
    shutil.copytree(release / "example", site)
    checked = subprocess.run([entry, "-t", "-c", site / "silly.conf"], cwd=root, env=env,
                             capture_output=True, timeout=20)
    assert checked.returncode == 0, checked.stderr
    assert not (site / "site.pid").exists() and not (root / "site.pid").exists()
    proc = subprocess.Popen([entry, "-m", "master", "-c", "silly.conf"], cwd=site, env=env,
                            preexec_fn=limits)
    try:
        expected = tuple((site / host[0] / "index.txt").read_bytes() for host in HOSTS)
        assert expected[0] != expected[1]
        wait_for(lambda: tuple(get(18080, host) for host in HOSTS) == expected, DEADLINE)
        assert int((site / "site.pid").read_text()) == proc.pid
        print("unchanged archive example: two distinct Host responses from the stable installed entry",
              flush=True)
    finally:
        proc.terminate()
        assert proc.wait(timeout=DEADLINE) == 0
    assert not (site / "site.pid").exists()


def lifecycle(first, second, root, env):
    prefix = root / "installed prefix"
    entry = install(first, prefix, env)
    first_inode = entry.stat().st_ino
    example_acceptance(first, entry, root, env)
    site = root / "site"
    site.mkdir()
    markers = {}
    body = b"admitted-old-response\n" * (1024 * 1024)
    for generation in ("one", "two", "three"):
        for host in HOSTS:
            marker = f"{generation}-{host}".encode()
            directory = site / marker.decode()
            directory.mkdir()
            (directory / "index.txt").write_bytes(marker)
            (directory / "large.txt").write_bytes(body if generation == "two" else marker)
            markers[generation, host] = marker
    conf = site / "silly.conf"
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        conf.write_text(f"""listen: {{host: 127.0.0.1, port: {port}}}
pid-file: site.pid
error-log: site.log
max-connections: 8
hosts:
  a.test:
    paths:
      /:
        file.dir: !file a.yml
  b.test:
    paths:
      /:
        file.dir: !file b.yml
""")
        def select(generation):
            for host in HOSTS:
                (site / f"{host[0]}.yml").write_text(f"{generation}-{host}\n")
        def validate():
            result = subprocess.run([entry, "-t", "-c", conf], cwd=site, env=env,
                                    capture_output=True, timeout=20)
            assert result.returncode == 0, result.stderr
        select("one")
        validate()
        assert not (site / "site.pid").exists() and not (site / "site.log").exists()
        print("offline validation: occupied loopback port, non-resolved Host names, no PID/log", flush=True)
    process = subprocess.Popen([entry, "-m", "master", "-c", conf], cwd=site, env=env,
                               preexec_fn=limits)
    pidfile = site / "site.pid"
    log = site / "site.log"
    old = None
    try:
        master = process.pid
        def current():
            return tuple(get(port, host) for host in HOSTS)
        def expected(generation):
            return tuple(markers[generation, host] for host in HOSTS)
        wait_for(lambda: current() == expected("one"), DEADLINE)
        assert int(pidfile.read_text()) == master
        lease = pidfile.stat().st_ino
        listener = listener_identity(master, port)
        worker = wait_for(lambda: next(iter(children(master)), None), DEADLINE)
        assert uses_image(master, first_inode)
        assert uses_image(worker, first_inode)
        if sys.platform.startswith("linux"):
            print(Path(f"/proc/{master}/limits").read_text())
            assert resource.prlimit(master, resource.RLIMIT_NOFILE) == (LIMIT, LIMIT)
            assert resource.prlimit(worker, resource.RLIMIT_NOFILE) == (LIMIT, LIMIT)
        uid = int(subprocess.check_output(["ps", "-o", "uid=", "-p", str(worker)]))
        assert uid == os.geteuid() != 0
        print(f"master={master} worker={worker} uid={uid} nofile={LIMIT}/{LIMIT} lease={lease} "
              f"listener={listener} executable_inode={first_inode}", flush=True)

        def stage(before, after, action, rejected=False):
            stop = threading.Event()
            ready = threading.Event()
            results = {host: [] for host in HOSTS}
            failures = []
            def client(host):
                while not stop.is_set():
                    try:
                        results[host].append(get(port, host))
                    except Exception as error:
                        failures.append(repr(error))
                    if all(results.values()):
                        ready.set()
                    time.sleep(.02)
            threads = [threading.Thread(target=client, args=(host,)) for host in HOSTS]
            for thread in threads:
                thread.start()
            try:
                assert ready.wait(5)
                previous = log.read_text().count("candidate preparation or handoff failed")
                action()
                if rejected:
                    wait_for(lambda: log.read_text().count("candidate preparation or handoff failed")
                             > previous, DEADLINE)
                wait_for(lambda: current() == expected(after), DEADLINE)
                wait_for(lambda: all(markers[after, host] in results[host] for host in HOSTS), DEADLINE)
            finally:
                stop.set()
                for thread in threads:
                    thread.join(5)
            assert not failures and not any(t.is_alive() for t in threads), failures
            for host, values in results.items():
                assert set(values) == {markers[before, host], markers[after, host]}, values
            assert int(pidfile.read_text()) == master and pidfile.stat().st_ino == lease
            assert listener_identity(master, port) == listener
            print(f"{before}->{after} rejected={rejected}: counts={ {h: len(v) for h,v in results.items()} } "
                  f"zero failed requests; deadline={DEADLINE}s", flush=True)

        def hup():
            process.send_signal(signal.SIGHUP)
        def change_two():
            select("two")
            validate()
            hup()
        stage("one", "two", change_two)
        wait_for(lambda: worker not in children(master), DEADLINE)
        old_worker = wait_for(lambda: next(iter(children(master)), None), DEADLINE)
        old = http.client.HTTPConnection("127.0.0.1", port, timeout=DEADLINE)
        old.request("GET", "/large.txt", headers={"Host": HOSTS[0]})
        response = old.getresponse()
        assert response.status == 200
        beginning = response.read(32768)
        assert beginning == body[:32768]

        def upgrade():
            install(second, prefix, env)
            assert entry.stat().st_ino != first_inode
            select("three")
            validate()
            hup()
        stage("two", "three", upgrade)
        new_inode = entry.stat().st_ino
        assert old_worker in children(master), "old response did not span handoff"
        new_worker = wait_for(lambda: next((pid for pid in children(master)
                                           if pid != old_worker and uses_image(pid, new_inode)), None), DEADLINE)
        assert uses_image(master, first_inode)
        received = hashlib.sha256(beginning + response.read()).hexdigest()
        assert received == hashlib.sha256(body).hexdigest()
        old.close()
        wait_for(lambda: old_worker not in children(master), DEADLINE)
        print(f"upgrade workers {old_worker}->{new_worker}, executable inode {first_inode}->{new_inode}; "
              f"drained {len(body)} bytes sha256={received}",
              flush=True)

        def reject():
            (site / "a.yml").write_text("missing-directory\n")
            result = subprocess.run([entry, "-t", "-c", conf], cwd=site, env=env,
                                    capture_output=True, timeout=20)
            assert result.returncode != 0
            hup()  # deliberate negative control; operator should not signal invalid input
        stage("three", "three", reject, rejected=True)
        assert new_worker in children(master)

        def rollback():
            install(first, prefix, env)
            select("one")
            validate()
            hup()
        stage("three", "one", rollback)
        wait_for(lambda: new_worker not in children(master), DEADLINE)
        assert current() == expected("one") and entry.stat().st_ino == first_inode
        print("rollback recovered both hosts using previous verified image", flush=True)
    finally:
        if old:
            old.close()
        process.terminate()
        assert process.wait(timeout=DEADLINE) == 0
    assert not pidfile.exists()
    return entry


def crash(entry, root, env):
    site = root / "site"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = site / "crash.conf"
    config.write_text(f"""listen: {{host: 127.0.0.1, port: {port}}}
hosts: {{a.test: {{paths: {{/: {{file.dir: one-a.test}}}}}}}}
""")
    def exercise(path):
        crash_env = dict(env, PATH=path)
        proc = subprocess.Popen([entry, "-c", config], cwd=site, env=crash_env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=limits)
        try:
            wait_for(lambda: get(port) == b"one-a.test", DEADLINE)
            proc.send_signal(signal.SIGABRT)
            _, output = proc.communicate(timeout=15)
            assert proc.returncode == -signal.SIGABRT, (proc.returncode, output)
            assert b"frame 0: 0x" in output and b"end crash report" in output
            assert 0 < output.count(b"frame ") <= 128 and len(output) < 131072
            return output
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    symbolizer = "atos" if sys.platform == "darwin" else "addr2line"
    assert shutil.which(symbolizer, path=env["PATH"]), "symbolizer required for symbolic check"
    annotated = exercise(env["PATH"])
    empty_path = root / "empty-path"
    empty_path.mkdir()
    raw = exercise(str(empty_path))
    print("symbolized crash:", annotated.decode(errors="replace"), flush=True)
    print("raw crash:", raw.decode(errors="replace"), flush=True)
    # A real packaged executable should expose at least one named function,
    # beyond the original bounded frame/image metadata.
    def annotations(report):
        prefixes = (b"fatal signal", b"frame ", b"image ", b"trace ", b"end crash report")
        return [line for line in report[report.index(b"fatal signal"):].splitlines()
                if not line.startswith(prefixes)]
    assert not annotations(raw), raw
    assert any(b"standalone_" in line or b"silly_" in line or b"main" in line
               for line in annotations(annotated)), annotated


def signed_ocsp(entry, root, env, client):
    sys.path.insert(0, str(Path(__file__).parent.parent / "ocsp"))
    from updater import ca_fixture, port, write_config, stop, await_observation
    directory = root / "signed-ocsp"
    directory.mkdir()
    # The local fixture's CA omits public networks; the custom updater receives
    # only the public chain and returns the freshly signed exact test DER.
    ca_dir = directory / "ca"
    chain, key, ca, response = ca_fixture(ca_dir, port())
    public = directory / "public"
    public.mkdir()
    (public / "index.html").write_text("stapled fixture\n")
    helper = directory / "fetch-status"
    helper.write_text(f"#!/bin/sh\nset -eu\n[ \"$#\" -eq 0 ]\ncat >/dev/null\ncat '{response}'\n")
    helper.chmod(0o700)
    config = directory / "site.conf"
    tls_port = port()
    write_config(config, tls_port, chain, key, public, helper)
    with (directory / "server.log").open("wb") as log:
        master = subprocess.Popen([entry, "-m", "master", "-c", config], cwd=directory,
                                  env=env, stdout=log, stderr=log)
        try:
            await_observation(tls_port, ca, True)
            for version in ("1.2", "1.3"):
                subprocess.run([client, "127.0.0.1", str(tls_port), "localhost", ca,
                                ca_dir / "leaf.pem", ca, response, version, "1", "-"],
                               check=True, timeout=20, env=env)
            print("signed OCSP exact DER, signer and leaf verified on TLS 1.2 and 1.3:",
                  digest(response), flush=True)
        finally:
            stop(master)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("first", "second"):
        parser.add_argument(name, type=Path)
        parser.add_argument(f"{name}_digest")
    parser.add_argument("--tools", type=Path)
    parser.add_argument("--wire-client", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="silly-phase3-") as directory:
        root = Path(directory)
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(root / "home"),
               "LANG": "C", "LC_ALL": "C", "TMPDIR": str(root)}
        if sys.platform == "darwin" and os.environ.get("OPENSSL"):
            env["OPENSSL"] = os.environ["OPENSSL"]
            env["PATH"] = str(Path(env["OPENSSL"]).parent) + ":" + env["PATH"]
        Path(env["HOME"]).mkdir()
        first = unpack(args.first.resolve(), args.first_digest, root / "first")
        second = unpack(args.second.resolve(), args.second_digest, root / "second")
        entry = lifecycle(first, second, root, env)
        print("installed first archive:", args.first_digest, "binary:", digest(entry), flush=True)
        fixtures = Path(__file__).parent.parent
        crash(entry, root, env)
        if args.tools:
            assert args.wire_client, "full phase requires prebuilt signed OCSP wire client"
            for script, extra in (("acme/pebble.py", ["--tools", str(args.tools.resolve())]),
                                  ("tickets/managed_policy.py", []),
                                  ("ocsp/managed.py", [])):
                subprocess.run([sys.executable, str(fixtures / script), str(entry), *extra],
                               env=env, cwd=root, check=True, timeout=360)
            signed_ocsp(entry, root, env, args.wire_client.resolve())
        else:
            print("ACME, tickets and OCSP not run: supply --tools", flush=True)
        prefix = entry.parent.parent
        unrelated = entry.with_name("operator-file")
        unrelated.write_bytes(b"preserve operator file")
        sample = root / "example-site" / "silly.conf"
        before = sample.read_bytes()
        subprocess.run(["sh", first / "install.sh", "--uninstall", "--prefix", prefix],
                       check=True, env=env, timeout=30)
        assert not entry.is_symlink() and not entry.exists()
        assert unrelated.read_bytes() == b"preserve operator file" and sample.read_bytes() == before
        print("verified archive uninstall preserved the separate site and shared bin file", flush=True)


if __name__ == "__main__":
    main()
