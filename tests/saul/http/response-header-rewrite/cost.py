"""Instrument a temporary source copy, leaving the production checkout unchanged."""
import collections
import http.client
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[4]
FIXTURE = Path("tests/saul/http/response-header-rewrite/cost_fixture.goose")
CLIENT = Path("tests/saul/http/response-header-rewrite/cost_client.mjs")


def inject(path, needle, replacement):
    source = path.read_text()
    assert source.count(needle) == 1, (path, needle)
    path.write_text(source.replace(needle, replacement))


def instrument(root):
    engine = root / "src/policy/header_rewrite/header_rewrite_fields.goose"
    inject(engine, "    if !valid(work.limits)", '    print("HR:stage");\n    if !valid(work.limits)')
    inject(engine, "    for index in fields.len {",
           '    for index in fields.len {\n        print("HR:field");')
    inject(engine, "    for command in commands {",
           '    for command in commands {\n        print("HR:rule");')
    inject(engine, "    for item in work.fields[..work.live_count] {",
           '    for item in work.fields[..work.live_count] {\n        print("HR:copy");')
    inject(engine, "        var joined: u8[..] = [..length];",
           '        print("HR:join");\n        var joined: u8[..] = [..length];')
    routes = root / "src/routing/server/route_server.goose"
    inject(routes, "        publish_informational(offer, 103, EMPTY_INFORMATIONAL_VIEWS",
           '        print("HR:auto");\n        publish_informational(offer, 103, EMPTY_INFORMATIONAL_VIEWS')


def unused_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def await_server(process, port):
    for _ in range(200):
        assert process.poll() is None, "fixture exited before listening"
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.025)
    raise AssertionError("fixture did not listen")


def h1_requests(port, path, expected):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        for _ in range(64):
            client.request("GET", path)
            reply = client.getresponse()
            assert reply.status == 200
            assert reply.getheader("X-App") == "ordinary"
            assert reply.getheader("X-Rewrite") == ("yes" if expected else None)
            assert reply.getheader("X-Other") is None
            assert reply.read() == b"ok"
    finally:
        client.close()


def workload(root, binary, proto, mode, path, expected):
    port = unused_port()
    logfile = root / "probe.log"
    with logfile.open("w") as log:
        process = subprocess.Popen([str(binary), str(port), mode], cwd=root, stdout=log, stderr=log)
        try:
            await_server(process, port)
            if proto == "h1":
                h1_requests(port, path, expected)
            else:
                subprocess.run(["node", str(root / CLIENT), str(port), path, "yes" if expected else "no"],
                               cwd=root, check=True, timeout=30)
        finally:
            process.terminate()
            process.wait(timeout=10)
    counts = collections.Counter(line for line in logfile.read_text().splitlines()
                                 if line.startswith("HR:"))
    want = {"HR:stage": 64, "HR:field": 64, "HR:rule": 64, "HR:copy": 128} if expected else {}
    assert dict(counts) == want, (proto, mode, path, counts, want)
    print(f"{proto} {mode} {path}: 64 responses, {dict(counts)}")


def deferred_file(root, binary):
    subprocess.run(["goose", "build", "tests/integration/static_portal/static_portal_test.goose",
                    "--offline", "-o", str(binary)], cwd=root, check=True, timeout=180)
    result = subprocess.run([str(binary)], cwd=root, check=True, timeout=120,
                            capture_output=True, text=True)
    lines = (result.stdout + result.stderr).splitlines()
    counts = collections.Counter(line for line in lines if line.startswith("HR:"))
    deliveries = sum("http access" in line and "outcome=delivered" in line for line in lines)
    assert deliveries > 0
    assert counts["HR:rule"] == counts["HR:stage"] == deliveries, (counts, deliveries)
    assert counts["HR:auto"] == 0
    print(f"h1 deferred file: {deliveries} delivered responses, {dict(counts)}")


def h2_file(root, binary):
    subprocess.run(["goose", "build", "tests/saul/http/response-header-rewrite/file_fixture.goose",
                    "--offline", "-o", str(binary)], cwd=root, check=True, timeout=180)
    public = root / "public"
    public.mkdir()
    (public / "asset.txt").write_text("hello file\n")
    (public / "special.txt").write_text("special file\n")
    (public / "sub").mkdir()
    port = unused_port()
    logfile = root / "file-probe.log"
    with logfile.open("w") as log:
        process = subprocess.Popen([str(binary), str(port), str(public)], cwd=root, stdout=log, stderr=log)
        try:
            await_server(process, port)
            subprocess.run(["node", str(root / "tests/saul/http/response-header-rewrite/file_client.mjs"),
                            str(port)], cwd=root, check=True, timeout=30)
        finally:
            process.terminate()
            process.wait(timeout=10)
    counts = collections.Counter(line for line in logfile.read_text().splitlines() if line.startswith("HR:"))
    assert counts["HR:stage"] == 8 and counts["HR:rule"] == 9, counts
    assert counts["HR:auto"] == 1
    print(f"h2 deferred file: 7 delivered responses and one 103, {dict(counts)}")


def h1_file_early(root, binary, policy, optout):
    port = unused_port()
    logfile = root / "h1-early-probe.log"
    with logfile.open("w") as log:
        process = subprocess.Popen([str(binary), str(port), str(root / "public"), policy],
                                   cwd=root, stdout=log, stderr=log)
        try:
            await_server(process, port)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                fields = b"No-Early-Hints: 1\r\n" if optout else b""
                client.sendall(b"GET /special.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" +
                               fields + b"\r\n")
                response = b""
                while True:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                    assert len(response) <= 65536
        finally:
            process.terminate()
            process.wait(timeout=10)
    expected = policy == "all" and not optout
    assert response.startswith(b"HTTP/1.1 103 " if expected else b"HTTP/1.1 200 "), response
    assert response.count(b"x-file-early: once\r\n") == int(expected)
    assert response.count(b"x-file-mode: special\r\n") == 1
    assert response.count(b"x-file-rewrite: once\r\n") == 1
    assert response.endswith(b"special file\n")
    counts = collections.Counter(line for line in logfile.read_text().splitlines() if line.startswith("HR:"))
    assert counts["HR:stage"] == 1 + int(expected)
    assert counts["HR:rule"] == 2 + int(expected)
    print(f"h1 deferred file early policy={policy} optout={optout}: {dict(counts)}")


def main():
    # The C emitter references included headers relative to the output path.
    # Use a stable real parent instead of macOS's symlinked /tmp directory.
    with tempfile.TemporaryDirectory(prefix="silly-rewrite-probes-", dir=Path.home()) as temp:
        root = Path(temp) / "source"
        shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        instrument(root)
        binary = Path(temp) / "cost-fixture"
        subprocess.run(["goose", "build", str(FIXTURE), "--offline", "-o", str(binary)],
                       cwd=root, check=True, timeout=180)
        for proto in ["h1", "h2"]:
            workload(root, binary, proto, "disabled", "/plain", False)
            workload(root, binary, proto, "enabled", "/plain", False)
            workload(root, binary, proto, "enabled", "/early-only/info", False)
            workload(root, binary, proto, "enabled", "/active/info", True)
        deferred_file(root, Path(temp) / "file-probe")
        h2_binary = Path(temp) / "h2-file-probe"
        h2_file(root, h2_binary)
        for policy, optout in [("all", False), ("all", True), ("default", False), ("none", False)]:
            h1_file_early(root, h2_binary, policy, optout)


if __name__ == "__main__":
    main()
