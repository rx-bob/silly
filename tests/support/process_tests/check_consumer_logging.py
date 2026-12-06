"""Exercise the external consumer binary over loopback and parse its drained JSON."""
import http.client
import json
import selectors
import socket
import subprocess
import sys


def run(binary, mode):
    with subprocess.Popen([binary, mode], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                assert selector.select(10), "consumer did not publish its listener"
            port = int(proc.stdout.readline())
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                client.request("GET", "/read/private?secret", headers={"X-Request-ID": "external-one"})
                response = client.getresponse()
                assert response.status == 200 and response.read() == b"ok"
            finally:
                client.close()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as control:
                control.sendall(b"GET /stop HTTP/1.1\r\nHost: localhost\r\n\r\n")
                _, stderr = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
    assert proc.returncode == 0, stderr
    rows = [json.loads(line) for line in stderr.splitlines()]
    assert rows[-1]["msg"] == "consumer closed server"
    if mode == "--off":
        assert len(rows) == 1
        return
    mapping, = [r for r in rows if r.get("route_path") == "/read/:id"]
    app, = [r for r in rows if r["msg"] == "consumer read"]
    access, = [r for r in rows if r["msg"] == "http access" and r.get("route_id") == mapping["route_id"]]
    assert app["request_id"] == access["request_id"] == "external-one"
    assert access["status"] == 200 and access["outcome"] == "delivered"
    assert b"private" not in stderr and b"secret" not in stderr


for option in ["--borrowed", "--off"]:
    run(sys.argv[1], option)
