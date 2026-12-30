#!/usr/bin/env python3
import http.client
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests" / "standalone"))
from fixture_support.directives import expected_directives


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_server(out_path):
    env = os.environ.copy()
    env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    subprocess.run(
        ["goose", "build", "-o", str(out_path), "cmd/silly-server/main.goose", "--offline"],
        cwd=ROOT,
        env=env,
        check=True,
    )


def wait_port(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on {port}")


def h2_frame(ftype, flags, sid, payload):
    length = len(payload)
    hdr = bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF, ftype, flags])
    return hdr + struct.pack("!I", sid & 0x7FFFFFFF) + payload


def hpack_lit(name, val):
    nb = name.encode("ascii")
    vb = val.encode("ascii")
    return bytes([0x00, len(nb)]) + nb + bytes([len(vb)]) + vb


def h2_req_block(method, path, authority, headers=None):
    out = bytearray()
    out += hpack_lit(":method", method)
    out += hpack_lit(":path", path)
    out += hpack_lit(":scheme", "http")
    out += hpack_lit(":authority", authority)
    for k, v in (headers or {}).items():
        out += hpack_lit(k.lower(), v)
    return bytes(out)


def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF from h2c")
        buf += chunk
    return bytes(buf)


def h2c_multiplex(port, requests):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        sock.sendall(h2_frame(0x4, 0x0, 0, b""))
        authority = f"127.0.0.1:{port}"
        out = []
        for batch_start in range(0, len(requests), 2):
            batch = requests[batch_start : batch_start + 2]
            sids = []
            for offset, (method, path, hdrs) in enumerate(batch):
                sid = 1 + (batch_start + offset) * 2
                sids.append(sid)
                block = h2_req_block(method, path, authority, hdrs)
                sock.sendall(h2_frame(0x1, 0x5, sid, block))

            results = {sid: {"status": None, "body": bytearray()} for sid in sids}
            done = set()
            while len(done) < len(sids):
                fh = read_exact(sock, 9)
                length = (fh[0] << 16) | (fh[1] << 8) | fh[2]
                ftype = fh[3]
                flags = fh[4]
                sid = struct.unpack("!I", fh[5:9])[0] & 0x7FFFFFFF
                payload = read_exact(sock, length) if length else b""
                if ftype == 0x4 and not (flags & 0x1):
                    sock.sendall(h2_frame(0x4, 0x1, 0, b""))
                elif ftype == 0x1 and sid in results:
                    if payload and payload[0] == 0x88:
                        results[sid]["status"] = 200
                    elif payload and payload[0] == 0x8D:
                        results[sid]["status"] = 404
                    else:
                        results[sid]["status"] = _decode_hpack_status(payload)
                    if flags & 0x1:
                        done.add(sid)
                elif ftype == 0x0 and sid in results:
                    results[sid]["body"] += payload
                    if flags & 0x1:
                        done.add(sid)
            for sid in sids:
                out.append((results[sid]["status"], bytes(results[sid]["body"])))
        return out
    finally:
        sock.close()


def _decode_hpack_status(block):
    i = 0
    static_status = {8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500}
    while i < len(block):
        b = block[i]
        if b & 0x80:
            idx = b & 0x7F
            if idx in static_status:
                return static_status[idx]
            i += 1
        elif (b & 0xC0) == 0x40 or (b & 0xF0) == 0x00 or (b & 0xF0) == 0x10:
            mask = 0x3F if (b & 0xC0) == 0x40 else 0x0F
            idx = b & mask
            i += 1
            if idx == 0:
                nlen = block[i] & 0x7F
                i += 1
                name = block[i : i + nlen]
                i += nlen
            else:
                name = b":status" if idx == 8 else b""
            vlen = block[i] & 0x7F
            i += 1
            val = block[i : i + vlen]
            i += vlen
            if name == b":status":
                return int(val.decode("ascii"))
        else:
            i += 1
    return 0


def check_directives_and_config_test(bin_path, td):
    out = subprocess.run([str(bin_path), "--list-directives"], capture_output=True, text=True, check=True)
    listed = [line.strip() for line in out.stdout.splitlines() if line.strip()]
    assert "acl" in listed, f"missing acl in --list-directives: {listed}"
    assert "acl.trusted-proxies" in listed, f"missing acl.trusted-proxies in --list-directives: {listed}"
    assert listed == sorted(expected_directives()), "directives mismatch expected_directives()"
    print(f"--list-directives OK ({len(listed)} directives)")

    invalid_configs = [
        ("bad_cidr", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        acl:\n          - allow:\n              remote_ip: ['999.999.999.999/24']\n"),
        ("bad_redirect_status", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        acl:\n          - redirect:\n              location: /login\n              status: 200\n"),
        ("bad_respond_status", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        acl:\n          - respond:\n              status: 99\n              body: nope\n"),
        ("crlf_header", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        acl:\n          - respond:\n              status: 503\n              headers:\n                X-Bad: \"a\\r\\nb\"\n"),
        ("framing_header", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        acl:\n          - respond:\n              status: 503\n              headers:\n                Content-Length: '10'\n"),
        ("bad_path_pred", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        acl:\n          - deny:\n              path: 'no-leading-slash'\n"),
        ("bad_method", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        acl:\n          - deny:\n              method: ['BAD METHOD']\n"),
        ("unknown_key", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        acl:\n          - allow:\n              unknown_pred: foo\n"),
        ("wrong_scope", "acl:\n  - deny: 403\n"),
        ("bad_trusted_proxy", "acl.trusted-proxies:\n  - not-an-ip\n"),
    ]
    for name, body in invalid_configs:
        p = td / f"invalid_{name}.yaml"
        p.write_text(body)
        res = subprocess.run([str(bin_path), "-m", "test", "-c", str(p)], capture_output=True, text=True)
        assert res.returncode != 0, f"expected invalid config {name} to fail -m test"
    print(f"Invalid config -m test OK ({len(invalid_configs)} rejected)")


def main():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        bin_path = td / "silly-server"
        build_server(bin_path)
        check_directives_and_config_test(bin_path, td)

        pub = td / "public"
        alt = td / "alt"
        err_dir = td / "errors"
        pub.mkdir()
        alt.mkdir()
        err_dir.mkdir()
        (pub / "index.txt").write_text("public-ok")
        (alt / "index.txt").write_text("alt-handler-ok")
        (pub / "403.html").write_text("custom-403-page")

        port = free_port()
        cfg = td / "silly.yaml"
        cfg.write_text(
            f"""max-connections: 8
listen:
  host: 127.0.0.1
  port: {port}
acl.trusted-proxies:
  - 127.0.0.1/32
hosts:
  "127.0.0.1:{port}":
    error-doc:
      - status: 403
        url: /403.html
    acl:
      - action: allow
        header:
          name: X-Global-Bypass
          exact: yes
    paths:
      /__h2_enable:
        proxy.reverse.url: "http://127.0.0.1:1/"
      /:
        file.dir: {pub}
      /err:
        file.dir: {err_dir}
      /open:
        file.dir: {pub}
      /order:
        acl:
          - action: allow
            header:
              name: X-Allow
              exact: "1"
          - action: deny
        file.dir: {pub}
      /redir:
        acl:
          - action: redirect
            location: /login
            status: 302
        file.dir: {pub}
      /maint:
        acl:
          - action: respond
            status: 503
            headers:
              Retry-After: "30"
            body: "maintenance"
        file.dir: {pub}
      /alt:
        acl:
          - action: use
            use:
              file.dir: {alt}
        file.dir: {pub}
      /xff:
        acl:
          - action: allow
            addr:
              - 10.20.0.0/16
          - action: deny
        file.dir: {pub}
      /direct:
        acl:
          - action: allow
            addr:
              cidrs:
                - 127.0.0.1/32
              forwarded: false
          - action: deny
        file.dir: {pub}
      /preds:
        acl:
          - action: deny
            method:
              - POST
          - action: deny
            user_agent:
              contains: BadBot
          - action: allow
            header:
              name: X-Tag
              ignore_case: true
              prefix: alpha
          - action: deny
        file.dir: {pub}
"""
        )
        res = subprocess.run([str(bin_path), "-m", "test", "-c", str(cfg)], capture_output=True, text=True)
        assert res.returncode == 0, f"valid config failed -m test:\n{res.stdout}\n{res.stderr}"
        proc = subprocess.Popen([str(bin_path), "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(port)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            cases = [
                ("GET", "/open/index.txt", {}, 200, b"public-ok"),
                ("GET", "/order/index.txt", {"X-Allow": "1"}, 200, b"public-ok"),
                ("GET", "/order/index.txt", {}, 403, b"custom-403-page"),
                ("GET", "/redir/index.txt", {}, 302, b""),
                ("GET", "/maint/index.txt", {}, 503, b"maintenance"),
                ("GET", "/alt/index.txt", {}, 200, b"alt-handler-ok"),
                ("GET", "/xff/index.txt", {"X-Forwarded-For": "1.2.3.4, 10.20.1.5"}, 200, b"public-ok"),
                ("GET", "/xff/index.txt", {"X-Forwarded-For": "10.20.1.5, 9.9.9.9"}, 403, b"custom-403-page"),
                ("GET", "/direct/index.txt", {"X-Forwarded-For": "10.20.1.5"}, 200, b"public-ok"),
                ("POST", "/preds/index.txt", {"X-Tag": "ALPHA-1"}, 403, b"custom-403-page"),
                ("GET", "/preds/index.txt", {"User-Agent": "EvilBadBot/2", "X-Tag": "ALPHA-1"}, 403, b"custom-403-page"),
                ("GET", "/preds/index.txt", {"User-Agent": "GoodClient/1", "X-Tag": "ALPHA-1"}, 200, b"public-ok"),
                ("GET", "/order/index.txt", {"X-Global-Bypass": "yes"}, 403, b"custom-403-page"),
            ]
            for method, path, hdrs, exp_status, exp_body in cases:
                conn.request(method, path, headers=hdrs)
                resp = conn.getresponse()
                body = resp.read()
                assert resp.status == exp_status, f"H1 {method} {path} {hdrs}: got {resp.status}, expected {exp_status}"
                if exp_body:
                    assert exp_body in body, f"H1 {method} {path}: body {body!r} missing {exp_body!r}"
                if exp_status == 302:
                    assert resp.getheader("Location") == "/login"
                if exp_status == 503:
                    assert resp.getheader("Retry-After") == "30"
            conn.close()
            print(f"HTTP/1.1 wire checks OK ({len(cases)} cases)")

            h2_reqs = [
                ("GET", "/open/index.txt", {}),
                ("GET", "/order/index.txt", {"X-Allow": "1"}),
                ("GET", "/order/index.txt", {}),
                ("GET", "/maint/index.txt", {}),
                ("GET", "/alt/index.txt", {}),
                ("GET", "/xff/index.txt", {"X-Forwarded-For": "1.2.3.4, 10.20.1.5"}),
            ]
            h2_res = h2c_multiplex(port, h2_reqs)
            exp_h2 = [
                (200, b"public-ok"),
                (200, b"public-ok"),
                (403, b"custom-403-page"),
                (503, b"maintenance"),
                (200, b"alt-handler-ok"),
                (200, b"public-ok"),
            ]
            for i, ((st, bd), (est, ebd)) in enumerate(zip(h2_res, exp_h2)):
                assert st == est, f"H2 stream {i}: got {st}, expected {est}"
                assert ebd in bd, f"H2 stream {i}: body {bd!r} missing {ebd!r}"
            print(f"HTTP/2 h2c multiplexed wire checks OK ({len(h2_reqs)} streams)")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    print("acl wire gate passed")


if __name__ == "__main__":
    main()
