import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/integration/general_web/virtual_hosts"))
import virtual_hosts_test as fixture


class Observations:
    def __init__(self, output):
        self.output = output
        self.state = {}

    def emit(self, label, action, args, **observed):
        self.state.update(observed)
        request = args if action == "init" else {"name": action, "args": args}
        self.output.write(label + "\t" + json.dumps(request, separators=(",", ":")) + "\t" +
                          json.dumps({"status": "accepted", "state": self.state}, separators=(",", ":")) + "\n")

    def fresh(self, created, token, selected, first):
        assert created > 0, created
        assert token == 0 and selected == -1, (token, selected)
        state = dict(prepared=True, selected=3, finished=False, established=False,
                     verified=token, required=0, dispatched=False)
        if first:
            self.emit("init", "init", [True], **state)
        else:
            self.emit("fresh", "fresh", [], **state)


class Server:
    def __init__(self, binary, tmp, stem, ca, leaf, clients, fallback):
        self.port = fixture.alloc_port()
        self.cert = leaf
        self.server_ca = ca
        self.fallback = fallback
        log = Path(tmp) / (stem + ".log")
        with log.open("wb") as out:
            self.process = subprocess.Popen(
                [binary, "auth" if fallback == 0 else "auth-nodefault", str(self.port),
                 leaf[0], leaf[1], clients[0], clients[1], "1" if fallback == 0 else "-1"],
                stderr=out, env={**os.environ, "SILLY_TEST_AUTH_OBSERVE": "1"})
        self.log = log.open("r", encoding="utf-8")

    def close(self):
        if self.process.poll() is not None:
            self.log.seek(0)
            print(self.log.read(), file=sys.stderr)
        else:
            self.process.terminate()
            self.process.wait(timeout=5)
        self.log.close()

    def event(self, kind, session=None):
        until = time.monotonic() + 5
        while time.monotonic() < until:
            line = self.log.readline()
            if line.startswith("AUTH_OBS "):
                fields = line.strip().split()
                assert fields[1] == kind, (kind, fields)
                if session is not None:
                    assert int(fields[2]) == session, fields
                return fields[2:]
            if self.process.poll() is not None:
                raise AssertionError(f"auth fixture exited: {line!r}")
            if not line:
                time.sleep(0.01)
        raise AssertionError(f"no provider observation {kind}")

    def connect(self):
        until = time.monotonic() + 5
        while True:
            try:
                return socket.create_connection(("127.0.0.1", self.port), timeout=5)
            except ConnectionRefusedError:
                if self.process.poll() is not None or time.monotonic() > until:
                    raise
                time.sleep(0.02)


def request(tls, reader, host):
    return fixture.send_and_read(reader, tls, (
        f"GET /health HTTP/1.1\r\nHost: {host}\r\n\r\n").encode("ascii"))


def trace_connection(server, replay, *, label, sni, known, client, peer, hosts, first):
    raw = server.connect()
    created = server.event("create")
    session = int(created[0])
    assert session != 0
    replay.fresh(session, int(created[1]), int(created[2]), first)
    ctx = fixture.make_mtls_client_context(server.server_ca, client,
        check_hostname=sni not in (None, "unknown.silly.test"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    tls = None
    reader = None
    first_response = None
    try:
        try:
            tls = ctx.wrap_socket(raw, server_hostname=sni)
            assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == server.cert[2]
            reader = fixture.BufferedReader(tls)
            first_response = request(tls, reader, hosts[0])
        except (ssl.SSLError, EOFError, ConnectionResetError, BrokenPipeError) as error:
            print(f"wire {label}: {type(error).__name__}: {error}", file=sys.stderr)
        result_fields = server.event("handshake", session)
        result, token, selected, api, admin = map(int, result_fields[1:6])
        assert not (api and admin), result_fields
        established = result > 0
        assert token == (1 if api else 2 if admin else 0), result_fields
        assert established == (first_response is not None), (result_fields, first_response)

        replay.emit(label + "-selection", "select", [known, server.fallback],
                    selected=selected if selected >= 0 else 3)
        replay.emit(label, "handshake", [peer], finished=True, established=established,
                    verified=token, dispatched=False)
        if not established:
            assert token == 0
            return
        for index, host in enumerate(hosts):
            if index == 0:
                status, _, body = first_response
            else:
                status, _, body = request(tls, reader, host)
            fields = server.event("scope", session)
            listener, scope, allowed = int(fields[1]), fields[2], int(fields[3])
            assert listener == 1
            required = {"web": 0, "api": 1, "admin": 2}[scope]
            dispatched = status == 200 and body.startswith(scope + "-health|")
            assert dispatched == bool(allowed), (host, status, body, fields)
            assert dispatched or status == 421, (host, status, body)
            replay.emit(label + "-head-" + str(index), "head", [required],
                        required=required, dispatched=dispatched)
    finally:
        if tls is not None:
            tls.close()
        else:
            raw.close()


def check_session_offer(server, client):
    context = fixture.make_mtls_client_context(server.server_ca, client)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    accepted_host = "api.silly.test" if client else "web.silly.test"
    rejected_host = "admin.silly.test" if client else "api.silly.test"
    with server.connect() as raw:
        with context.wrap_socket(raw, server_hostname=accepted_host) as tls:
            status, _, body = request(tls, fixture.BufferedReader(tls), accepted_host)
            assert status == 200
            saved = tls.session
            assert saved is not None and not saved.has_ticket
    with server.connect() as raw:
        with context.wrap_socket(raw, server_hostname=accepted_host, session=saved) as tls:
            assert not tls.session_reused
            assert request(tls, fixture.BufferedReader(tls), accepted_host)[0] == 200
    response = None
    try:
        with server.connect() as raw:
            with context.wrap_socket(raw, server_hostname=rejected_host, session=saved) as tls:
                assert not tls.session_reused
                response = request(tls, fixture.BufferedReader(tls), rejected_host)
    except ssl.SSLError as error:
        alert = "UNKNOWN_CA" if client else "CERTIFICATE_REQUIRED"
        assert alert in str(error), error
    else:
        raise AssertionError(f"expected fresh client authentication rejection: {response}")
    print(f"saved session offered: {accepted_host}; ticket absent, same scope not reused, "
          f"fresh {rejected_host} connection rejected by its CA policy")


def main(binary, output):
    with tempfile.TemporaryDirectory() as tmp, open(output, "w", encoding="utf-8") as out:
        ca, leaf, _ = fixture.make_ca_and_leaves(tmp)
        clients = fixture.make_client_auth_material(tmp)
        replay = Observations(out)
        server = Server(binary, tmp, "default", ca, leaf, clients, 0)
        try:
            cases = [
                ("public", "web.silly.test", 0, None, 0, ["web.silly.test", "api.silly.test"]),
                ("trusted-a", "api.silly.test", 1, clients[2], 2,
                 ["api.silly.test", "alt.silly.test", "web.silly.test", "admin.silly.test"]),
                ("trusted-b", "admin.silly.test", 2, clients[3], 2,
                 ["admin.silly.test", "web.silly.test", "api.silly.test"]),
                ("missing-a", "api.silly.test", 1, None, 0, ["api.silly.test"]),
                ("untrusted-a", "api.silly.test", 1, clients[4], 1, ["api.silly.test"]),
                ("untrusted-b", "admin.silly.test", 2, clients[2], 1, ["admin.silly.test"]),
                ("default-absent", None, 3, None, 0, ["web.silly.test"]),
                ("default-unknown", "unknown.silly.test", 3, None, 0, ["web.silly.test"]),
            ]
            for i, (label, sni, known, client, peer, hosts) in enumerate(cases):
                trace_connection(server, replay, label=label, sni=sni, known=known, client=client,
                                 peer=peer, hosts=hosts, first=i == 0)
            check_session_offer(server, None)
            check_session_offer(server, clients[2])
        finally:
            server.close()
        server = Server(binary, tmp, "no-default", ca, leaf, clients, 3)
        try:
            trace_connection(server, replay, label="no-default", sni=None, known=3,
                             client=None, peer=0, hosts=["web.silly.test"], first=True)
        finally:
            server.close()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
