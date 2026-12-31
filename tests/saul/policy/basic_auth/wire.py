#!/usr/bin/env python3
import base64
import hashlib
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


def build_bin(target, out_path):
    env = os.environ.copy()
    env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    subprocess.run(
        ["goose", "build", "-o", str(out_path), target, "--offline"],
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


def sha1_hash(password):
    return "{SHA}" + base64.b64encode(hashlib.sha1(password.encode("utf-8")).digest()).decode("ascii")


def apr1_hash(password):
    openssl = os.environ.get("OPENSSL", "openssl")
    res = subprocess.run([openssl, "passwd", "-apr1", password], capture_output=True, text=True, check=True)
    return res.stdout.strip()


def basic_hdr(user, password):
    tok = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {tok}"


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


def check_directives_and_config_test(bin_path, td):
    out = subprocess.run([str(bin_path), "--list-directives"], capture_output=True, text=True, check=True)
    listed = [line.strip() for line in out.stdout.splitlines() if line.strip()]
    assert "basic-auth" in listed, f"missing basic-auth in --list-directives: {listed}"
    assert listed == sorted(expected_directives()), "directives mismatch expected_directives()"
    print(f"--list-directives OK ({len(listed)} directives)")

    bad_ht = td / "bad.htpasswd"
    bad_ht.write_text("not_a_valid_line_without_colon\n")
    empty_ht = td / "empty.htpasswd"
    empty_ht.write_text("")
    good_ht = td / "good.htpasswd"
    good_ht.write_text(f"alice:{sha1_hash('secret')}\n")

    invalid_configs = [
        ("missing_htpasswd", f"hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        basic-auth:\n          realm: Test\n          file: {td / 'does_not_exist'}\n"),
        ("bad_htpasswd_line", f"hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        basic-auth:\n          realm: Test\n          file: {bad_ht}\n"),
        ("missing_realm", f"hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        basic-auth:\n          file: {good_ht}\n"),
        ("empty_realm", f"hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        basic-auth:\n          realm: ''\n          file: {good_ht}\n"),
        ("ctrl_realm", f"hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        basic-auth:\n          realm: \"bad\\nrealm\"\n          file: {good_ht}\n"),
        ("unknown_key", f"hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        basic-auth:\n          realm: Test\n          file: {good_ht}\n          bogus: 1\n"),
        ("wrong_scope", f"basic-auth:\n  realm: Test\n  file: {good_ht}\n"),
        ("missing_htpasswd_key", "hosts:\n  '127.0.0.1:8080':\n    paths:\n      /:\n        basic-auth:\n          realm: Test\n"),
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
        cgi_bin = td / "silly-cgi"
        build_bin("cmd/silly-server/main.goose", bin_path)
        build_bin("cmd/silly-cgi/main.goose", cgi_bin)
        check_directives_and_config_test(bin_path, td)

        pub = td / "public"
        pub.mkdir()
        (pub / "index.txt").write_text("protected-ok")
        (pub / ".htpasswd").write_text("secret-htpasswd")
        (pub / ".htaccess").write_text("secret-htaccess")
        (pub / "401.html").write_text("custom-401-body")

        cgi_dir = td / "cgi-bin"
        cgi_dir.mkdir()
        (cgi_dir / "cgi").mkdir()
        cgi_script = (
            f"#!{sys.executable}\n"
            "import os\n"
            "print('Content-Type: text/plain\\r\\n\\r\\n', end='')\n"
            "for k in ('REMOTE_USER', 'AUTH_TYPE', 'HTTP_PROXY', 'HTTP_X_SPOOF', 'HTTP_REMOTE_USER'):\n"
            "    print(f'{k}={os.environ.get(k, \"<UNSET>\")}')\n"
        )
        for env_cgi in (cgi_dir / "env.py", cgi_dir / "cgi" / "env.py"):
            env_cgi.write_text(cgi_script)
            env_cgi.chmod(0o755)

        htpasswd = td / "htpasswd"
        htpasswd.write_text(
            f"apruser:{apr1_hash('aprpass')}\n"
            f"shauser:{sha1_hash('shapass:with:colons')}\n"
        )

        access_log = td / "access.log"
        port = free_port()
        cfg = td / "silly.yaml"
        cfg.write_text(
            f"""max-connections: 8
listen:
  host: 127.0.0.1
  port: {port}
access-log:
  path: {access_log}
  format: "%m %U %s %u"
hosts:
  "127.0.0.1:{port}":
    error-doc:
      - status: 401
        url: /401.html
    paths:
      /__h2_enable:
        proxy.reverse.url: "http://127.0.0.1:1/"
      /:
        file.dir: {pub}
      /auth:
        basic-auth:
          realm: 'Secret "Zone"'
          file: {htpasswd}
        file.dir: {pub}
      /auth/open:
        basic-auth: OFF
        file.dir: {pub}
      /acl-sat:
        acl:
          - action: allow
            header:
              name: X-Bypass
              exact: "1"
          - action: use
            use:
              basic-auth:
                realm: AclRealm
                file: {htpasswd}
        file.dir: {pub}
      /cgi:
        basic-auth:
          realm: CgiRealm
          file: {htpasswd}
        file.dir: {cgi_dir}
        file.custom-handler:
          - extension: .py
            fastcgi.spawn:
              command: "{cgi_bin}"
            fastcgi.document_root: {cgi_dir}
"""
        )
        proc = subprocess.Popen([str(bin_path), "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(port)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

            # 1. Missing / wrong-scheme / malformed / oversized Authorization -> 401 + escaped realm + error-doc 401
            for hdrs in [
                {},
                {"Authorization": "Bearer tok"},
                {"Authorization": "Basic !!!notbase64!!!"},
                {"Authorization": "Basic " + base64.b64encode(b"nocolon").decode("ascii")},
                {"Authorization": "Basic " + "A" * 1030},
            ]:
                conn.request("GET", "/auth/index.txt", headers=hdrs)
                r = conn.getresponse()
                body = r.read().decode("utf-8")
                assert r.status == 401, f"expected 401, got {r.status}"
                www = r.getheader("WWW-Authenticate")
                assert www == 'Basic realm="Secret \\"Zone\\""', f"bad WWW-Authenticate: {www!r}"
                assert body == "custom-401-body", f"expected custom 401 body, got {body!r}"

            # 2. Valid $apr1$ and {SHA} (colon-in-password) -> 200; wrong password -> 401
            apr_hdr = {"Authorization": basic_hdr("apruser", "aprpass")}
            sha_hdr = {"Authorization": basic_hdr("shauser", "shapass:with:colons")}
            bad_hdr = {"Authorization": basic_hdr("apruser", "wrong")}

            for hdrs in [apr_hdr, sha_hdr]:
                conn.request("GET", "/auth/index.txt", headers=hdrs)
                r = conn.getresponse()
                assert r.status == 200 and r.read() == b"protected-ok"

            conn.request("GET", "/auth/index.txt", headers=bad_hdr)
            r = conn.getresponse()
            r.read()
            assert r.status == 401

            # 3. .ht* denial even with valid credentials (CVE-2024-38474)
            for ht_path in [
                "/auth/.htpasswd",
                "/auth/.htaccess",
                "/auth/%2ehtpasswd",
                "/auth/%2e%68%74access",
                "/auth/.%68tpasswd",
                "/auth/.HTPASSWD",
            ]:
                conn.request("GET", ht_path, headers=apr_hdr)
                r = conn.getresponse()
                r.read()
                assert r.status == 404, f"expected 404 on {ht_path}, got {r.status}"

            # 4. basic-auth: OFF -> 200 even with bogus Authorization (CVE-2026-156125 + CVE-2026-93582)
            conn.request("GET", "/auth/open/index.txt", headers={"Authorization": basic_hdr("spoofed", "bad")})
            r = conn.getresponse()
            assert r.status == 200 and r.read() == b"protected-ok"

            # 5. ACL satisfy-any (allow header OR use: basic-auth)
            conn.request("GET", "/acl-sat/index.txt", headers={"X-Bypass": "1"})
            r = conn.getresponse()
            assert r.status == 200 and r.read() == b"protected-ok"

            conn.request("GET", "/acl-sat/index.txt", headers=sha_hdr)
            r = conn.getresponse()
            assert r.status == 200 and r.read() == b"protected-ok"

            conn.request("GET", "/acl-sat/index.txt")
            r = conn.getresponse()
            r.read()
            assert r.status == 401

            # 5b. FastCGI/CGI REMOTE_USER + AUTH_TYPE + CVE-2016-5385 / CVE-2026-52845 stripping
            cgi_hdrs = {
                "Authorization": basic_hdr("apruser", "aprpass"),
                "Proxy": "http://evil.example/",
                "Remote_User": "spoofed",
                "X_Spoof": "bad",
            }
            conn.request("GET", "/cgi/env.py", headers=cgi_hdrs)
            r = conn.getresponse()
            cgi_body = r.read().decode("utf-8")
            assert r.status == 200, f"expected 200 on /cgi/env.py, got {r.status}"
            assert "REMOTE_USER=apruser" in cgi_body, f"missing REMOTE_USER in {cgi_body!r}"
            assert "AUTH_TYPE=Basic" in cgi_body, f"missing AUTH_TYPE in {cgi_body!r}"
            assert "HTTP_PROXY=<UNSET>" in cgi_body, f"Proxy header not stripped: {cgi_body!r}"
            assert "HTTP_REMOTE_USER=<UNSET>" in cgi_body, f"Remote_User not stripped: {cgi_body!r}"
            assert "HTTP_X_SPOOF=<UNSET>" in cgi_body, f"X_Spoof not stripped: {cgi_body!r}"

            conn.close()
            print("H1 + ACL + error-doc + .ht* + CVE checks OK")

            # 6. H2 multiplexed 2-stream batches
            h2_res = h2c_multiplex(
                port,
                [
                    ("GET", "/auth/index.txt", apr_hdr),
                    ("GET", "/auth/index.txt", sha_hdr),
                    ("GET", "/auth/index.txt", {}),
                    ("GET", "/auth/.htpasswd", apr_hdr),
                    ("GET", "/auth/%2ehtpasswd", sha_hdr),
                    ("GET", "/auth/open/index.txt", {"Authorization": basic_hdr("spoofed", "x")}),
                ],
            )
            assert h2_res[0] == (200, b"protected-ok"), f"h2[0]={h2_res[0]}"
            assert h2_res[1] == (200, b"protected-ok"), f"h2[1]={h2_res[1]}"
            assert h2_res[2][0] == 401, f"h2[2]={h2_res[2]}"
            assert h2_res[3][0] == 404, f"h2[3]={h2_res[3]}"
            assert h2_res[4][0] == 404, f"h2[4]={h2_res[4]}"
            assert h2_res[5] == (200, b"protected-ok"), f"h2[5]={h2_res[5]}"
            print("H2 multiplexed 2-stream batches OK")

            # 7. Access log %u verification
            time.sleep(0.1)
            log_lines = access_log.read_text().splitlines()
            assert any("GET /auth/index.txt 200 apruser" in l for l in log_lines), "missing apruser %u in access log"
            assert any("GET /auth/index.txt 200 shauser" in l for l in log_lines), "missing shauser %u in access log"
            assert any("GET /auth/index.txt 401 -" in l for l in log_lines), "missing 401 - in access log"
            assert any("GET /auth/open/index.txt 200 -" in l for l in log_lines), "spoofed user leaked on OFF route"
            assert not any("spoofed" in l for l in log_lines), "spoofed username appeared in access log"
            print("Access log %u + CVE-2026-156125/93582 OK")
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    print("basic_auth wire gate passed")


if __name__ == "__main__":
    main()
