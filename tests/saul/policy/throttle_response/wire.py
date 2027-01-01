#!/usr/bin/env python3
import http.client
import http.server
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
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
        ["goose", "build", "-O2", "-o", str(out_path), "cmd/silly-server/main.goose", "--offline"],
        cwd=ROOT,
        env=env,
        check=True,
    )


def wait_port(port, proc=None):
    for _ in range(100):
        if proc is not None and proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", "replace")
            raise RuntimeError(f"server exited rc={proc.returncode}: {err}")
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


def h2_req_block(method, path, authority):
    out = bytearray()
    out += hpack_lit(":method", method)
    out += hpack_lit(":path", path)
    out += hpack_lit(":scheme", "http")
    out += hpack_lit(":authority", authority)
    return bytes(out)


def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF from h2c")
        buf += chunk
    return bytes(buf)


class BackendHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        payload = b"B" * 65536
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(payload)))
        if self.path == "/slow":
            self.send_header("X-Traffic", "32768")
        elif self.path == "/h2slow":
            self.send_header("X-Traffic", "16384")
        elif self.path == "/bad":
            self.send_header("X-Traffic", "0")
        elif self.path == "/multi":
            self.send_header("X-Traffic", "100, 200")
        self.end_headers()
        self.wfile.write(payload)


def start_backend(port):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), BackendHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def test_h2_multiplexed_and_rst(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    s.sendall(h2_frame(0x4, 0x0, 0, b""))
    s.sendall(h2_frame(0x8, 0x0, 0, struct.pack("!I", 1048576)))

    authority = f"127.0.0.1:{port}"
    t0 = time.perf_counter()
    s.sendall(h2_frame(0x1, 0x5, 1, h2_req_block("GET", "/proxy/h2slow", authority)))
    s.sendall(h2_frame(0x1, 0x5, 3, h2_req_block("GET", "/proxy/fast", authority)))

    data = {1: 0, 3: 0}
    done = {}
    headers_raw = {1: bytearray(), 3: bytearray()}
    while len(done) < 2:
        hdr = read_exact(s, 9)
        flen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
        ftype, flags = hdr[3], hdr[4]
        sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
        payload = read_exact(s, flen) if flen else b""
        if ftype == 0x4 and (flags & 0x1) == 0:
            s.sendall(h2_frame(0x4, 0x1, 0, b""))
        elif ftype == 0x1 and sid in headers_raw:
            headers_raw[sid] += payload
            if flags & 0x1:
                done[sid] = time.perf_counter() - t0
        elif ftype == 0x0 and sid in data:
            data[sid] += len(payload)
            if len(payload) > 0:
                s.sendall(h2_frame(0x8, 0x0, 0, struct.pack("!I", len(payload))))
                s.sendall(h2_frame(0x8, 0x0, sid, struct.pack("!I", len(payload))))
            if flags & 0x1:
                done[sid] = time.perf_counter() - t0

    assert data[1] == 65536 and data[3] == 65536, f"h2 data mismatch: {data}"
    assert b"x-traffic" not in bytes(headers_raw[1]).lower(), "X-Traffic leaked on H2 stream 1"
    assert done[3] < 0.8, f"H2 unthrottled sibling blocked (HOL): {done[3]:.3f}s"
    assert done[1] >= 2.0, f"H2 throttled stream finished too fast: {done[1]:.3f}s"

    s.sendall(h2_frame(0x1, 0x5, 5, h2_req_block("GET", "/proxy/h2slow", authority)))
    s.sendall(h2_frame(0x3, 0x0, 5, struct.pack("!I", 8)))
    s.sendall(h2_frame(0x1, 0x5, 7, h2_req_block("GET", "/proxy/fast", authority)))
    d7 = 0
    while True:
        hdr = read_exact(s, 9)
        flen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
        ftype, flags = hdr[3], hdr[4]
        sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
        payload = read_exact(s, flen) if flen else b""
        if ftype == 0x0 and sid == 7:
            d7 += len(payload)
            if len(payload) > 0:
                s.sendall(h2_frame(0x8, 0x0, 0, struct.pack("!I", len(payload))))
                s.sendall(h2_frame(0x8, 0x0, 7, struct.pack("!I", len(payload))))
            if flags & 0x1:
                break
    assert d7 == 65536, f"H2 stream 7 after RST_STREAM failed: {d7}"
    s.close()
    print(f"H2 multiplexed OK: stream3={done[3]:.3f}s stream1={done[1]:.3f}s + RST_STREAM scrub OK")


def main():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        server_bin = td / "silly-server"
        build_server(server_bin)

        out = subprocess.run([str(server_bin), "--list-directives"], capture_output=True, text=True, check=True)
        got_dirs = [line.strip() for line in out.stdout.splitlines() if line.strip()]
        exp_dirs = expected_directives()
        assert got_dirs == exp_dirs, f"directives mismatch: {len(got_dirs)} vs {len(exp_dirs)}"
        print(f"--list-directives OK: {len(got_dirs)} sorted directives")

        bad_conf = td / "bad.conf"
        bad_conf.write_text(
            "listen: 8080\n"
            "throttle-response: MAYBE\n"
            "hosts:\n"
            '  "127.0.0.1:8080":\n'
            "    paths:\n"
            "      /:\n"
            "        file.dir: /tmp\n"
        )
        r = subprocess.run([str(server_bin), "-m", "test", "-c", str(bad_conf)], capture_output=True, text=True)
        assert r.returncode != 0, "expected -m test to reject invalid throttle-response"

        pub = td / "public"
        pub.mkdir()
        (pub / "blob.bin").write_bytes(b"A" * 65536)

        port = free_port()
        backend_port = free_port()
        backend = start_backend(backend_port)

        conf = td / "silly.conf"
        conf.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {port}
throttle-response: ON
max-delegations: 3
hosts:
  "127.0.0.1:{port}":
    paths:
      /slow:
        header.set: "X-Traffic: 32768"
        file.dir: "{pub}"
      /off:
        throttle-response: OFF
        header.set: "X-Traffic: 32768"
        file.dir: "{pub}"
      /fast:
        file.dir: "{pub}"
      /proxy:
        proxy.reverse.url: "http://127.0.0.1:{backend_port}"
"""
        )

        proc = subprocess.Popen([str(server_bin), "-c", str(conf)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(port, proc)

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            t0 = time.perf_counter()
            conn.request("GET", "/slow/blob.bin")
            r1 = conn.getresponse()
            b1 = r1.read()
            dt1 = time.perf_counter() - t0
            assert r1.status == 200 and len(b1) == 65536
            assert r1.getheader("X-Traffic") is None, "X-Traffic leaked on /slow"
            assert dt1 >= 1.3, f"/slow finished too fast: {dt1:.3f}s"

            t0 = time.perf_counter()
            conn.request("GET", "/fast/blob.bin")
            r2 = conn.getresponse()
            b2 = r2.read()
            dt2 = time.perf_counter() - t0
            assert r2.status == 200 and len(b2) == 65536
            assert dt2 < 0.4, f"keep-alive /fast leaked rate: {dt2:.3f}s"

            t0 = time.perf_counter()
            conn.request("GET", "/off/blob.bin")
            r3 = conn.getresponse()
            b3 = r3.read()
            dt3 = time.perf_counter() - t0
            assert r3.status == 200 and len(b3) == 65536
            assert r3.getheader("X-Traffic") == "32768", "child OFF should preserve X-Traffic"
            assert dt3 < 0.4, f"child OFF should not throttle: {dt3:.3f}s"

            t0 = time.perf_counter()
            conn.request("GET", "/proxy/slow")
            r4 = conn.getresponse()
            b4 = r4.read()
            dt4 = time.perf_counter() - t0
            assert r4.status == 200 and len(b4) == 65536
            assert r4.getheader("X-Traffic") is None
            assert dt4 >= 1.3, f"/proxy/slow finished too fast: {dt4:.3f}s"

            for bad_path in ("/proxy/bad", "/proxy/multi"):
                t0 = time.perf_counter()
                conn.request("GET", bad_path)
                rb = conn.getresponse()
                bb = rb.read()
                dtb = time.perf_counter() - t0
                assert rb.status == 200 and len(bb) == 65536
                assert rb.getheader("X-Traffic") is None, f"invalid X-Traffic leaked on {bad_path}"
                assert dtb < 0.4, f"invalid X-Traffic throttled on {bad_path}: {dtb:.3f}s"
            conn.close()
            print(f"H1 wire OK: /slow={dt1:.3f}s /fast(ka)={dt2:.3f}s /off={dt3:.3f}s /proxy/slow={dt4:.3f}s")

            test_h2_multiplexed_and_rst(port)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            backend.shutdown()
    print("throttle_response wire gate passed")


if __name__ == "__main__":
    main()
