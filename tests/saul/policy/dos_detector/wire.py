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


def build_bin(target, out_path):
    env = os.environ.copy()
    env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    subprocess.run(
        ["goose", "build", "-O2", "-o", str(out_path), target, "--offline"],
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
                    st = _decode_hpack_status(payload)
                    if st:
                        results[sid]["status"] = st
                    if flags & 0x1:
                        done.add(sid)
                elif ftype == 0x0 and sid in results:
                    results[sid]["body"].extend(payload)
                    if flags & 0x1:
                        done.add(sid)
                elif ftype == 0x3 and sid in results:
                    done.add(sid)
            for sid in sids:
                out.append((results[sid]["status"], bytes(results[sid]["body"])))
        return out
    finally:
        sock.close()


def check_directives(bin_path):
    res = subprocess.run([str(bin_path), "--list-directives"], capture_output=True, text=True, check=True)
    got = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    exp = expected_directives()
    assert got == exp, f"directive mismatch: len(got)={len(got)} len(exp)={len(exp)}"
    assert "dos-detector" in got and len(got) == len(expected_directives())
    print(f"--list-directives OK: {len(got)} sorted directives including dos-detector")


def check_invalid_configs(bin_path, td):
    bad_cases = [
        ("bad_off_str", "dos-detector: MAYBE"),
        ("zero_threshold", "dos-detector:\n          threshold: 0"),
        ("zero_ban_period", "dos-detector:\n          ban-period: 0"),
        ("zero_period", "dos-detector:\n          period: 0"),
        ("invalid_status", "dos-detector:\n          status: 200"),
        ("zero_cache_size", "dos-detector:\n          cache-size: 0"),
        ("bad_forwarded", "dos-detector:\n          forwarded: MAYBE"),
        ("crlf_header", 'dos-detector:\n          headers:\n            X-Bad: "a\\r\\nb"'),
        ("bad_retry_after", "dos-detector:\n          retry-after: MAYBE"),
        ("unknown_key", "dos-detector:\n          bogus-key: 1"),
    ]
    for name, block in bad_cases:
        cfg = td / f"bad_{name}.yaml"
        cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: 8080
hosts:
  "127.0.0.1:8080":
    paths:
      /:
        {block}
        file.dir: {td}
"""
        )
        res = subprocess.run([str(bin_path), "-m", "test", "-c", str(cfg)], capture_output=True, text=True)
        assert res.returncode != 0, f"expected -m test failure for {name}"
    print(f"Invalid -m test config rejections OK: {len(bad_cases)}/{len(bad_cases)} rejected")


def h1_get(port, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, body


def main():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        bin_path = td / "silly-server"
        build_bin("cmd/silly-server/main.goose", bin_path)

        check_directives(bin_path)
        check_invalid_configs(bin_path, td)

        pub = td / "public"
        pub.mkdir()
        (pub / "index.html").write_text("ok\n")
        (pub / "429.html").write_text("custom-429-error-doc\n")

        backend_port = free_port()
        proxy_port = free_port()

        backend_cfg = td / "backend.yaml"
        backend_cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {backend_port}
hosts:
  "127.0.0.1:{backend_port}":
    paths:
      /:
        file.dir: {pub}
"""
        )
        proxy_cfg = td / "proxy.yaml"
        proxy_cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {proxy_port}
hosts:
  "127.0.0.1:{proxy_port}":
    paths:
      /default:
        dos-detector:
          period: 10
          threshold: 3
          ban-period: 1
          cache-size: 64
        file.dir: {pub}
      /custom:
        dos-detector:
          period: 10
          threshold: 2
          ban-period: 10
          cache-size: 64
          status: 429
          retry-after: true
          headers:
            X-RateLimit: limited
          body: "slow down"
        file.dir: {pub}
      /off:
        dos-detector: OFF
        file.dir: {pub}
      /untrusted:
        dos-detector:
          period: 10
          threshold: 2
          ban-period: 10
          cache-size: 64
          forwarded: false
        file.dir: {pub}
      /trusted:
        acl.trusted-proxies:
          - "127.0.0.1/32"
        dos-detector:
          period: 10
          threshold: 2
          ban-period: 10
          cache-size: 64
          forwarded: true
          status: 429
        file.dir: {pub}
      /dual:
        acl.trusted-proxies:
          - "127.0.0.1/32"
        dos-detector:
          period: 10
          threshold: 2
          ban-period: 10
          cache-size: 64
          forwarded: true
          status: 429
        file.dir: {pub}
      /acl-bypass:
        acl:
          - action: allow
            addr: "127.0.0.1/32"
          - action: use
            use:
              dos-detector:
                period: 10
                threshold: 1
                ban-period: 10
                cache-size: 64
                status: 429
        file.dir: {pub}
      /errdoc:
        dos-detector:
          period: 10
          threshold: 1
          ban-period: 10
          cache-size: 64
          status: 429
          retry-after: true
        error-doc:
          - status: 429
            url: /errpages/429.html
        file.dir: {pub}
      /errpages:
        dos-detector:
          period: 10
          threshold: 1
          ban-period: 10
          cache-size: 64
          status: 429
          retry-after: true
        file.dir: {pub}
      /h2burst:
        dos-detector:
          period: 10
          threshold: 3
          ban-period: 10
          cache-size: 64
          status: 429
        proxy.reverse.url: http://127.0.0.1:{backend_port}
"""
        )
        for name, cpath in (("backend", backend_cfg), ("proxy", proxy_cfg)):
            chk = subprocess.run([str(bin_path), "-m", "test", "-c", str(cpath)], capture_output=True, text=True)
            assert chk.returncode == 0, f"{name} config invalid:\n{chk.stdout}\n{chk.stderr}"
        backend = subprocess.Popen(
            [str(bin_path), "-c", str(backend_cfg)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        proxy = subprocess.Popen(
            [str(bin_path), "-c", str(proxy_cfg)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(backend_port)
            wait_port(proxy_port)

            # (3) H1 threshold trigger -> default 403 and ban expiry recovery -> 200
            for _ in range(3):
                st, _, _ = h1_get(proxy_port, "/default/index.html")
                assert st == 200
            st, _, _ = h1_get(proxy_port, "/default/index.html")
            if st == 200:
                st, _, _ = h1_get(proxy_port, "/default/index.html")
            assert st == 403, f"expected 403, got {st}"
            time.sleep(1.2)
            st, _, _ = h1_get(proxy_port, "/default/index.html")
            assert st == 200, f"expected 200 after ban expiry, got {st}"
            print("Scenario 3 OK: H1 threshold -> 403 -> ban expiry -> 200")

            # (4) H1 custom 429 + Retry-After + custom header + body
            for _ in range(2):
                st, _, _ = h1_get(proxy_port, "/custom/index.html")
                assert st == 200
            st, hdrs, body = h1_get(proxy_port, "/custom/index.html")
            assert st == 429
            assert "retry-after" in hdrs
            assert hdrs.get("x-ratelimit") == "limited"
            assert body == b"slow down"
            print("Scenario 4 OK: H1 custom 429 + Retry-After + custom header + body")

            # (5) H1 child dos-detector: OFF bypass
            for _ in range(5):
                st, _, _ = h1_get(proxy_port, "/off/index.html")
                assert st == 200
            print("Scenario 5 OK: H1 dos-detector OFF bypass")

            # (6) H1 untrusted XFF spoof attempt blocked on direct peer
            for _ in range(2):
                st, _, _ = h1_get(proxy_port, "/untrusted/index.html", {"X-Forwarded-For": "198.51.100.1"})
                assert st == 200
            st, _, _ = h1_get(proxy_port, "/untrusted/index.html", {"X-Forwarded-For": "198.51.100.2"})
            assert st == 403, f"expected 403 on untrusted XFF spoof, got {st}"
            print("Scenario 6 OK: H1 untrusted XFF spoof blocked on direct peer")

            # (7) H1 trusted proxy XFF client isolation
            for _ in range(2):
                st, _, _ = h1_get(proxy_port, "/trusted/index.html", {"X-Forwarded-For": "198.51.100.10"})
                assert st == 200
            st, _, _ = h1_get(proxy_port, "/trusted/index.html", {"X-Forwarded-For": "198.51.100.10"})
            assert st == 429
            st, _, _ = h1_get(proxy_port, "/trusted/index.html", {"X-Forwarded-For": "198.51.100.11"})
            assert st == 200
            print("Scenario 7 OK: H1 trusted proxy XFF client isolation")

            # (8) H1 dual-stack IPv4 + ::ffff: and IPv6 long/compressed canonicalization sharing one bucket
            st, _, _ = h1_get(proxy_port, "/dual/index.html", {"X-Forwarded-For": "203.0.113.5"})
            assert st == 200
            st, _, _ = h1_get(proxy_port, "/dual/index.html", {"X-Forwarded-For": "::ffff:203.0.113.5"})
            assert st == 200
            st, _, _ = h1_get(proxy_port, "/dual/index.html", {"X-Forwarded-For": "203.0.113.5"})
            assert st == 429

            v6_long = "2001:0db8:0000:0000:0000:0000:0000:0001"
            st, _, _ = h1_get(proxy_port, "/dual/index.html", {"X-Forwarded-For": v6_long})
            assert st == 200
            st, _, _ = h1_get(proxy_port, "/dual/index.html", {"X-Forwarded-For": "2001:db8::1"})
            assert st == 200
            st, _, _ = h1_get(proxy_port, "/dual/index.html", {"X-Forwarded-For": "2001:db8::1"})
            assert st == 429
            print("Scenario 8 OK: dual-stack IPv4/::ffff: and IPv6 canonicalization share bucket")

            # (9) H1 acl IP whitelist allow bypassing acl use: { dos-detector }
            for _ in range(4):
                st, _, _ = h1_get(proxy_port, "/acl-bypass/index.html")
                assert st == 200
            print("Scenario 9 OK: acl allow bypasses acl use: { dos-detector }")

            # (10) H1 error-doc 429 custom page non-recursion + Retry-After preservation
            st, _, _ = h1_get(proxy_port, "/errdoc/index.html")
            assert st == 200
            st, hdrs, body = h1_get(proxy_port, "/errdoc/index.html")
            assert st == 429
            assert "retry-after" in hdrs
            assert b"custom-429-error-doc" in body
            print("Scenario 10 OK: error-doc 429 non-recursion + Retry-After preserved")

            # (11) H2 multiplexed stream burst counting
            h2_reqs = [
                ("GET", "/h2burst/index.html", {}),
                ("GET", "/h2burst/index.html", {}),
                ("GET", "/h2burst/index.html", {}),
                ("GET", "/h2burst/index.html", {}),
            ]
            h2_res = h2c_multiplex(proxy_port, h2_reqs)
            statuses = [st for st, _ in h2_res]
            assert statuses == [200, 200, 200, 429], f"unexpected H2 burst statuses: {statuses}"
            print("Scenario 11 OK: H2 multiplexed stream burst counting [200, 200, 200, 429]")
        finally:
            for p in (proxy, backend):
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=5)

    print("dos_detector wire gate passed")


if __name__ == "__main__":
    main()
