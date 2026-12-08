"""Exercise a public HTTP listener and a private two-worker status mount."""
import http.client
import json
import os
import threading
import signal
import select
import socket
import subprocess
import sys
import time
from contextlib import ExitStack


STATUS_BYTES_MAX = 65536


def read_body(response):
    body = response.read(STATUS_BYTES_MAX + 1)
    assert len(body) <= STATUS_BYTES_MAX
    return body


def ready_ports(server):
    assert select.select([server.stdout], [], [], 5)[0], 'status fixture startup timed out'
    line = server.stdout.readline(128)
    assert line.endswith('\n')
    return tuple(map(int, line.split()))


def request(port, path, method="GET", headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), read_body(response)
    finally:
        connection.close()


def owner_connections(site, register):
    connections = []
    owners = {}
    for _ in range(8):
        connection = http.client.HTTPConnection("127.0.0.1", site, timeout=5)
        register(connection)
        connections.append(connection)
        connection.request("GET", "/owner")
        response = connection.getresponse()
        assert response.status == 200
        owner = int(read_body(response))
        if owner not in owners:
            owners[owner] = connection
        if len(owners) == 2:
            break
    assert len(owners) == 2
    for connection in connections:
        if connection not in owners.values():
            connection.close()
    return owners


def check(site, admin):
    assert request(site, "/server-status/json", headers={"Host": "admin"})[0] == 404
    for suffix in ("", "/", "/json"):
        assert request(admin, "/ops/guarded" + suffix)[0] == 403
    headers = {"Authorization": "Bearer fixture"}
    restricted = request(admin, "/ops/guarded/json?show=events,ssl", headers=headers)
    assert restricted[0] == 200 and "ssl" in json.loads(restricted[2])
    assert "events" not in json.loads(restricted[2])
    assert request(admin, "/server-status/nope")[0] == 404
    cross_origin = request(admin, "/server-status/json", headers={"Origin": "https://other.invalid"})
    assert cross_origin[0] == 200
    assert not any(name.lower().startswith("access-control-") for name in cross_origin[1])
    assert request(admin, "/server-status/json", method="POST")[0] == 405
    assert request(admin, "/server-status/?show=ssl", method="HEAD")[2] == b""
    assert request(admin, "/server-status/json?show=ssl&show=main")[0] == 400
    names = {"main", "requests", "events", "durations", "memory", "ssl"}
    for selection in [*sorted(names), "errors", "missing", ""]:
        code, reply_headers, body = request(admin, "/server-status/json?show=" + selection)
        assert code == 200 and reply_headers["Content-Type"] == "application/json"
        assert "no-store" in reply_headers["Cache-Control"]
        expected = {"events"} if selection == "errors" else names.intersection({selection})
        assert names.intersection(json.loads(body)) == expected

    time.sleep(.5)
    def events():
        return json.loads(request(admin, "/server-status/json?show=events")[2])["events"]
    baseline = events()
    assert request(site, "/app-error")[0] == 500
    time.sleep(.5)
    assert events()["generated_errors"] == baseline["generated_errors"]
    with socket.create_connection(("127.0.0.1", site), timeout=3) as malformed:
        malformed.sendall(b"POST /work/id HTTP/1.1\r\nHost: site\r\nContent-Length: invalid\r\n\r\n")
        assert b"400" in malformed.recv(1024)
    deadline = time.monotonic() + 4
    while events()["generated_client_errors"] <= baseline["generated_client_errors"]:
        assert time.monotonic() < deadline
        time.sleep(.05)

    with ExitStack() as stack:
        def register(connection):
            stack.callback(connection.close)
        owners = owner_connections(site, register)
        for index, connection in owners.items():
            connection.sock.sendall((f"POST /work/private-path-{index}?private-query=yes HTTP/1.1\r\n"
                          "Host: private-authority\r\nAuthorization: private-credential\r\n"
                          "Content-Length: 128\r\n\r\nprivate-body").encode())
        deadline = time.monotonic() + 5
        while True:
            code, _, body = request(admin, "/server-status/json")
            assert code == 200
            data = json.loads(body)
            assert data["owners_expected"] == 2
            if data["complete"] and {row["owner"] for row in data["requests"]["rows"]} == {0, 1}:
                break
            if time.monotonic() > deadline:
                raise AssertionError(data)
            time.sleep(.05)
        assert {owner["owner"] for owner in data["main"]["owners"]} == {0, 1}
        assert data["durations"]["enabled"] is False
        for path in ("/server-status", "/server-status/", "/server-status/json"):
            code, _, body = request(admin, path)
            assert code == 200 and len(body) <= 65536
            assert b"private-" not in body
            if not path.endswith("json"):
                assert b"Complete snapshot" in body and b"HTTP/2 stream capacity" in body



def check_union(server_path):
    env = dict(os.environ, SILLY_STATUS_UNION="1")
    server = subprocess.Popen([server_path], stdout=subprocess.PIPE, text=True, env=env)
    connections = []
    try:
        site, admin = ready_ports(server)
        owners = owner_connections(site, connections.append)
        admin_conn = None
        for _ in range(10):
            conn = http.client.HTTPConnection("127.0.0.1", admin, timeout=3)
            connections.append(conn)
            conn.request("GET", "/server-status/json")
            response = conn.getresponse()
            body = read_body(response)
            if response.status == 200:
                admin_conn = conn
                break
            assert response.status == 404
            conn.close()
        assert admin_conn is not None
        def poll():
            admin_conn.request("GET", "/server-status/json")
            response = admin_conn.getresponse()
            assert response.status == 200
            return json.loads(read_body(response))
        deadline = time.monotonic() + 5
        while True:
            first = poll()
            if first["complete"] and first["durations"]["total"]["count"] >= 2:
                break
            assert time.monotonic() < deadline, first
            time.sleep(.05)
        assert first["durations"]["enabled"]
        held = owners[1]
        result = []
        def stall():
            held.request("GET", "/stall")
            reply = held.getresponse()
            result.append((reply.status, read_body(reply)))
        worker = threading.Thread(target=stall)
        worker.start()
        time.sleep(1.35)
        before = time.monotonic()
        stale = poll()
        assert time.monotonic() - before < 1.5, stale
        assert not stale["complete"] and 1 in stale["stale"], stale
        assert stale["owners_present"] == 1
        worker.join(timeout=4)
        assert result == [(200, b"home")]
        deadline = time.monotonic() + 5
        while True:
            recovered = poll()
            if recovered["complete"]:
                break
            assert time.monotonic() < deadline
            time.sleep(.05)
        assert recovered["durations"]["total"]["count"] > first["durations"]["total"]["count"]
        print("heterogeneous plans, lifetime instrumentation union, stale owner and recovery passed")
    finally:
        for conn in connections:
            conn.close()
        server.send_signal(signal.SIGTERM)
        try:
            assert server.wait(timeout=8) == 0
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=3)
            raise


def main():
    with subprocess.Popen([sys.argv[1]], stdout=subprocess.PIPE, text=True) as server:
        try:
            site, admin = ready_ports(server)
            check(site, admin)
        finally:
            server.send_signal(signal.SIGTERM)
            try:
                assert server.wait(timeout=8) == 0
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=3)
                raise
    print("two-owner status, host isolation, authorization, privacy, query selection and HTML passed")
    check_union(sys.argv[1])


if __name__ == "__main__":
    main()
