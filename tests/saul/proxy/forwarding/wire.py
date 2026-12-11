#!/usr/bin/env python3
import http.client
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

INTERPOSE_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <sys/socket.h>

static atomic_int g_getpeername = 0;
static atomic_int g_getsockname = 0;
static atomic_int g_in_hook = 0;

static int is_downstream_conn_fd(int fd, int (*real_getsockname)(int, struct sockaddr *, socklen_t *),
    int (*real_getpeername)(int, struct sockaddr *, socklen_t *)) {
    const char *port_env = getenv("SILLY_PERF_PORT");
    if (!port_env) return 1;
    int target_port = atoi(port_env);
    struct sockaddr_storage local_ss;
    socklen_t local_len = sizeof(local_ss);
    if (real_getsockname(fd, (struct sockaddr *)&local_ss, &local_len) != 0) return 0;
    int local_port = 0;
    if (local_ss.ss_family == AF_INET) {
        local_port = ntohs(((struct sockaddr_in *)&local_ss)->sin_port);
    } else if (local_ss.ss_family == AF_INET6) {
        local_port = ntohs(((struct sockaddr_in6 *)&local_ss)->sin6_port);
    }
    if (local_port != target_port) return 0;
    struct sockaddr_storage peer_ss;
    socklen_t peer_len = sizeof(peer_ss);
    return real_getpeername(fd, (struct sockaddr *)&peer_ss, &peer_len) == 0;
}

__attribute__((destructor))
static void dump_counts(void) {
    const char *path = getenv("SILLY_SYSCALL_LOG");
    if (!path) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "getpeername=%d\ngetsockname=%d\n",
        atomic_load(&g_getpeername), atomic_load(&g_getsockname));
    fclose(f);
}

#if defined(__APPLE__)
#define DYLD_INTERPOSE(_replacement,_replacee) \
   __attribute__((used)) static struct{ const void* replacement; const void* replacee; } _interpose_##_replacee \
            __attribute__ ((section ("__DATA,__interpose"))) = { (const void*)(unsigned long)&_replacement, (const void*)(unsigned long)&_replacee };

int my_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    if (!atomic_exchange(&g_in_hook, 1)) {
        if (is_downstream_conn_fd(fd, getsockname, getpeername)) {
            atomic_fetch_add(&g_getpeername, 1);
        }
        atomic_store(&g_in_hook, 0);
    }
    return getpeername(fd, addr, len);
}
int my_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    if (!atomic_exchange(&g_in_hook, 1)) {
        if (is_downstream_conn_fd(fd, getsockname, getpeername)) {
            atomic_fetch_add(&g_getsockname, 1);
        }
        atomic_store(&g_in_hook, 0);
    }
    return getsockname(fd, addr, len);
}
DYLD_INTERPOSE(my_getpeername, getpeername)
DYLD_INTERPOSE(my_getsockname, getsockname)
#else
#include <dlfcn.h>
int getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    static int (*real_fn)(int, struct sockaddr *, socklen_t *) = NULL;
    static int (*real_sock)(int, struct sockaddr *, socklen_t *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "getpeername");
    if (!real_sock) real_sock = dlsym(RTLD_NEXT, "getsockname");
    if (!atomic_exchange(&g_in_hook, 1)) {
        if (is_downstream_conn_fd(fd, real_sock, real_fn)) {
            atomic_fetch_add(&g_getpeername, 1);
        }
        atomic_store(&g_in_hook, 0);
    }
    return real_fn(fd, addr, len);
}
int getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    static int (*real_fn)(int, struct sockaddr *, socklen_t *) = NULL;
    static int (*real_peer)(int, struct sockaddr *, socklen_t *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "getsockname");
    if (!real_peer) real_peer = dlsym(RTLD_NEXT, "getpeername");
    if (!atomic_exchange(&g_in_hook, 1)) {
        if (is_downstream_conn_fd(fd, real_fn, real_peer)) {
            atomic_fetch_add(&g_getsockname, 1);
        }
        atomic_store(&g_in_hook, 0);
    }
    return real_fn(fd, addr, len);
}
#endif
"""


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, proc=None, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"server exited early ({proc.returncode}): {proc.stderr.read()}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                pass
            time.sleep(0.05)
            return
        except OSError:
            time.sleep(0.05)
    err = proc.stderr.read() if proc is not None and proc.poll() is not None else ""
    raise RuntimeError(f"port {port} did not open: {err}")


def wait_unix(path, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(path)
                    return
            except OSError:
                pass
        time.sleep(0.05)
    raise RuntimeError(f"unix socket {path} did not open")


def compile_interposer(tmp: Path) -> Path:
    src = tmp / "interpose.c"
    src.write_text(INTERPOSE_C)
    if platform.system() == "Darwin":
        out = tmp / "libinterpose.dylib"
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", str(src), "-o", str(out)], check=True)
    else:
        out = tmp / "libinterpose.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", str(src), "-o", str(out), "-ldl"], check=True)
    return out


class RecordingUpstream:
    def __init__(self, tls_ctx=None, unix_path=None):
        self.tls_ctx = tls_ctx
        self.unix_path = unix_path
        self.records = []
        self._stop = False
        self._conn_seq = 0
        if unix_path:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.bind(unix_path)
            self.port = 0
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("127.0.0.1", 0))
            self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._conn_seq += 1
            cid = self._conn_seq
            threading.Thread(target=self._handle, args=(conn, cid), daemon=True).start()

    def _handle(self, conn, cid):
        try:
            conn.settimeout(3.0)
            buf = b""
            pp_line = b""
            # Peek first bytes to detect PROXY v1 line at offset 0
            first = conn.recv(4096)
            if not first:
                return
            buf = first
            if buf.startswith(b"PROXY "):
                while b"\r\n" not in buf:
                    more = conn.recv(4096)
                    if not more:
                        return
                    buf += more
                idx = buf.index(b"\r\n") + 2
                pp_line = buf[:idx]
                buf = buf[idx:]
            tls_client_hello = False
            if self.tls_ctx is not None:
                while len(buf) < 2:
                    more = conn.recv(4096)
                    if not more:
                        return
                    buf += more
                tls_client_hello = buf[0] == 0x16 and buf[1] == 0x03
                self._record(cid, pp_line, tls_client_hello, b"")
                # Re-inject buffered bytes into a memory BIO for SSL handshake
                s_srv, s_cli = socket.socketpair()
                if buf:
                    s_cli.sendall(buf)
                def pump():
                    try:
                        while True:
                            conn.settimeout(0.2)
                            try:
                                d = conn.recv(4096)
                                if not d:
                                    break
                                s_cli.sendall(d)
                            except socket.timeout:
                                continue
                    except OSError:
                        pass
                    finally:
                        s_cli.close()
                def pump_back():
                    try:
                        while True:
                            d = s_cli.recv(4096)
                            if not d:
                                break
                            conn.sendall(d)
                    except OSError:
                        pass
                # Actually simpler: use memory BIO!
                s_srv.close()
                s_cli.close()
                in_bio = ssl.MemoryBIO()
                out_bio = ssl.MemoryBIO()
                in_bio.write(buf)
                ssl_obj = self.tls_ctx.wrap_bio(in_bio, out_bio, server_side=True)
                while True:
                    try:
                        ssl_obj.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        out = out_bio.read()
                        if out:
                            conn.sendall(out)
                        more = conn.recv(4096)
                        if not more:
                            return
                        in_bio.write(more)
                out = out_bio.read()
                if out:
                    conn.sendall(out)
                req_buf = b""
                while b"\r\n\r\n" not in req_buf:
                    try:
                        chunk = ssl_obj.read(4096)
                        if not chunk:
                            break
                        req_buf += chunk
                    except ssl.SSLWantReadError:
                        more = conn.recv(4096)
                        if not more:
                            break
                        in_bio.write(more)
                self._record(cid, pp_line, tls_client_hello, req_buf)
                ssl_obj.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                out = out_bio.read()
                if out:
                    conn.sendall(out)
                return

            while True:
                while b"\r\n\r\n" not in buf:
                    more = conn.recv(4096)
                    if not more:
                        return
                    buf += more
                head_end = buf.index(b"\r\n\r\n") + 4
                head = buf[:head_end]
                buf = buf[head_end:]
                self._record(cid, pp_line, False, head)
                pp_line = b""
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                if b"connection: close" in head.lower():
                    return
        except OSError:
            pass
        finally:
            conn.close()

    def _record(self, cid, pp_line, tls_hello, head_bytes):
        lines = head_bytes.decode("latin1", errors="replace").split("\r\n")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        self.records.append({
            "conn_id": cid,
            "pp_line": pp_line.decode("latin1", errors="replace"),
            "tls_client_hello": tls_hello,
            "request_line": lines[0],
            "headers": headers,
        })

    def stop(self):
        self._stop = True
        self.sock.close()
        self.thread.join(timeout=2.0)


def generate_cert(tmp: Path):
    cert = tmp / "cert.pem"
    key = tmp / "key.pem"
    openssl = os.environ.get("OPENSSL", "openssl")
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(key), "-out", str(cert),
        "-days", "1", "-nodes", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


def start_server(binary: str, conf_path: Path, extra_env=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        [binary, "-c", str(conf_path)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc


def stop_server(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def run_syscall_perf_gate(binary: str, interposer: Path, tmp: Path):
    upstream = RecordingUpstream()
    try:
        # Case 1: forwarding OFF -> 0 getpeername, 0 getsockname
        port_off = free_port()
        log_off = tmp / "syscalls_off.log"
        conf_off = tmp / "perf_off.conf"
        conf_off.write_text(
            f"listen: {port_off}\n"
            "proxy.emit-via-header: OFF\n"
            "proxy.emit-x-forwarded-headers: OFF\n"
            "proxy.proxy-protocol: OFF\n"
            "hosts:\n"
            "  localhost:\n"
            "    paths:\n"
            "      /:\n"
            f"        proxy.reverse.url: http://127.0.0.1:{upstream.port}\n"
        )
        env_key = "DYLD_INSERT_LIBRARIES" if platform.system() == "Darwin" else "LD_PRELOAD"
        proc = start_server(binary, conf_off, {
            env_key: str(interposer),
            "SILLY_SYSCALL_LOG": str(log_off),
            "SILLY_PERF_PORT": str(port_off),
        })
        try:
            wait_port(port_off)
            conn = http.client.HTTPConnection("127.0.0.1", port_off, timeout=5)
            for _ in range(3):
                conn.request("GET", "/off")
                r = conn.getresponse()
                assert r.status == 200 and r.read() == b"ok"
            conn.close()
        finally:
            stop_server(proc)
        counts = dict(line.split("=") for line in log_off.read_text().splitlines())
        assert int(counts["getpeername"]) == 0, f"expected 0 getpeername when OFF, got {counts}"
        assert int(counts["getsockname"]) == 0, f"expected 0 getsockname when OFF, got {counts}"

        # Case 2: default forwarding ON -> <=1 getpeername, 0 getsockname across keepalive reuse
        port_on = free_port()
        log_on = tmp / "syscalls_on.log"
        conf_on = tmp / "perf_on.conf"
        conf_on.write_text(
            f"listen: {port_on}\n"
            "hosts:\n"
            "  localhost:\n"
            "    paths:\n"
            "      /:\n"
            f"        proxy.reverse.url: http://127.0.0.1:{upstream.port}\n"
        )
        proc = start_server(binary, conf_on, {
            env_key: str(interposer),
            "SILLY_SYSCALL_LOG": str(log_on),
            "SILLY_PERF_PORT": str(port_on),
        })
        try:
            wait_port(port_on)
            conn = http.client.HTTPConnection("127.0.0.1", port_on, timeout=5)
            for _ in range(3):
                conn.request("GET", "/on")
                r = conn.getresponse()
                assert r.status == 200 and r.read() == b"ok"
            conn.close()
        finally:
            stop_server(proc)
        counts = dict(line.split("=") for line in log_on.read_text().splitlines())
        assert int(counts["getpeername"]) <= 1, f"expected <=1 getpeername on keepalive, got {counts}"
        assert int(counts["getsockname"]) == 0, f"expected 0 getsockname when PP OFF, got {counts}"
        print(f"syscall perf gate passed: off=(0,0) on=({counts['getpeername']},{counts['getsockname']})")
    finally:
        upstream.stop()


def send_h2_tls_get(port: int, host: str):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            assert tls.selected_alpn_protocol() == "h2"
            tls.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            # Empty client SETTINGS frame
            tls.sendall(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            # HPACK literal header block: :method GET (0x82), :scheme https (0x87),
            # :path / (0x84), :authority <host> (0x41 + len + bytes)
            host_b = host.encode()
            hpack = bytes([0x82, 0x87, 0x84, 0x41, len(host_b)]) + host_b
            frame_hdr = len(hpack).to_bytes(3, "big") + bytes([0x01, 0x05]) + (1).to_bytes(4, "big")
            tls.sendall(frame_hdr + hpack)
            data = b""
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b"ok" in data:
                    return
            raise RuntimeError("did not receive H2 response body")


def run_live_e2e(binary: str, tmp: Path):
    cert, key = generate_cert(tmp)
    tls_srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_srv_ctx.load_cert_chain(str(cert), str(key))

    up_plain = RecordingUpstream()
    up_tls = RecordingUpstream(tls_ctx=tls_srv_ctx)
    up_unix_path = str(tmp / "up.sock")
    up_unix = RecordingUpstream(unix_path=up_unix_path)

    try:
        # 1. HTTP/1.1 + HTTP/2 TLS + pool isolation + inbound/outbound PROXY
        p_h1 = free_port()
        p_h2 = free_port()
        p_pp = free_port()
        u_down_path = str(tmp / "down.sock")

        conf1 = tmp / "e2e.conf"
        conf1.write_text(
            f"listen: {p_h1}\n"
            "hosts:\n"
            "  localhost:\n"
            "    paths:\n"
            "      /:\n"
            f"        proxy.reverse.url: http://127.0.0.1:{up_plain.port}\n"
            "      /pp:\n"
            "        proxy.timeout.keepalive: 0\n"
            "        proxy.proxy-protocol: ON\n"
            f"        proxy.reverse.url: http://127.0.0.1:{up_plain.port}\n"
            "      /nopp:\n"
            "        proxy.proxy-protocol: OFF\n"
            f"        proxy.reverse.url: http://127.0.0.1:{up_plain.port}\n"
            "      /unix-up:\n"
            "        proxy.timeout.keepalive: 0\n"
            "        proxy.proxy-protocol: ON\n"
            f"        proxy.reverse.url: http://[unix:{up_unix_path}]/\n"
        )
        proc = start_server(binary, conf1)
        try:
            wait_port(p_h1, proc)
            # H1 with spoofed XFP + Via coalescing
            conn = http.client.HTTPConnection("127.0.0.1", p_h1, timeout=5)
            conn.request("GET", "/hello", headers={"Host": "localhost", "Via": "1.0 prev", "X-Forwarded-Proto": "https"})
            r = conn.getresponse()
            assert r.status == 200 and r.read() == b"ok"
            conn.close()
            rec = up_plain.records[-1]
            assert rec["headers"]["via"] == "1.0 prev, 1.1 localhost", rec
            assert rec["headers"]["x-forwarded-for"] == "127.0.0.1", rec
            assert rec["headers"]["x-forwarded-proto"] == "http", rec

            # Pool isolation: /pp (PP ON) then /nopp (PP OFF) to same upstream
            conn = http.client.HTTPConnection("127.0.0.1", p_h1, timeout=5)
            conn.request("GET", "/pp")
            assert conn.getresponse().read() == b"ok"
            pp_rec = up_plain.records[-1]
            assert pp_rec["pp_line"].startswith("PROXY TCP4 127.0.0.1 127.0.0.1 "), pp_rec
            conn.request("GET", "/nopp")
            assert conn.getresponse().read() == b"ok"
            nopp_rec = up_plain.records[-1]
            assert nopp_rec["pp_line"] == "", nopp_rec
            assert nopp_rec["conn_id"] != pp_rec["conn_id"], "PROXY-tainted socket was reused!"
            conn.close()

            # Outbound PP over unix://
            conn = http.client.HTTPConnection("127.0.0.1", p_h1, timeout=5)
            conn.request("GET", "/unix-up")
            assert conn.getresponse().read() == b"ok"
            conn.close()
            u_rec = up_unix.records[-1]
            assert u_rec["pp_line"].startswith("PROXY TCP4 127.0.0.1 127.0.0.1 "), u_rec
        finally:
            stop_server(proc)

        # 1b. H2 TLS downstream -> upstream
        conf_h2 = tmp / "h2.conf"
        conf_h2.write_text(
            f"listen:\n  port: {p_h2}\n  ssl:\n    certificate-file: {cert}\n    key-file: {key}\n"
            "hosts:\n"
            "  localhost:\n"
            "    paths:\n"
            "      /:\n"
            f"        proxy.reverse.url: http://127.0.0.1:{up_plain.port}\n"
        )
        proc = start_server(binary, conf_h2)
        try:
            wait_port(p_h2, proc)
            send_h2_tls_get(p_h2, "localhost")
            rec = up_plain.records[-1]
            assert rec["headers"]["via"] == "2 localhost", rec
            assert rec["headers"]["x-forwarded-for"] == "127.0.0.1", rec
            assert rec["headers"]["x-forwarded-proto"] == "https", rec
        finally:
            stop_server(proc)

        # 2. Inbound PROXY protocol + Outbound PP to TLS upstream (pre-TLS wire order)
        conf2 = tmp / "pp_tls.conf"
        conf2.write_text(
            f"listen:\n  port: {p_pp}\n  proxy-protocol: ON\n"
            "proxy.preserve-x-forwarded-proto: ON\n"
            "proxy.timeout.keepalive: 0\n"
            "proxy.proxy-protocol: ON\n"
            "hosts:\n"
            "  localhost:\n"
            "    paths:\n"
            "      /:\n"
            f"        proxy.reverse.url: https://127.0.0.1:{up_tls.port}\n"
        )
        proc = start_server(binary, conf2)
        try:
            wait_port(p_pp, proc)
            with socket.create_connection(("127.0.0.1", p_pp), timeout=5) as s:
                s.sendall(
                    b"PROXY TCP4 203.0.113.5 198.51.100.2 55555 443\r\n"
                    b"GET /chain HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Proto: custom\r\nConnection: close\r\n\r\n"
                )
                while True:
                    c = s.recv(4096)
                    if not c:
                        break
            t_rec = up_tls.records[-1]
            assert t_rec["pp_line"] == "PROXY TCP4 203.0.113.5 198.51.100.2 55555 443\r\n", t_rec
            assert t_rec["tls_client_hello"], t_rec
        finally:
            stop_server(proc)

        # 2b. Inbound PROXY protocol + Outbound PP to plain upstream + preserve XFP ON
        p_pp_plain = free_port()
        conf2b = tmp / "pp_plain.conf"
        conf2b.write_text(
            f"listen:\n  port: {p_pp_plain}\n  proxy-protocol: ON\n"
            "proxy.preserve-x-forwarded-proto: ON\n"
            "proxy.timeout.keepalive: 0\n"
            "proxy.proxy-protocol: ON\n"
            "hosts:\n"
            "  localhost:\n"
            "    paths:\n"
            "      /:\n"
            f"        proxy.reverse.url: http://127.0.0.1:{up_plain.port}\n"
        )
        proc = start_server(binary, conf2b)
        try:
            wait_port(p_pp_plain, proc)
            with socket.create_connection(("127.0.0.1", p_pp_plain), timeout=5) as s:
                s.sendall(
                    b"PROXY TCP4 203.0.113.5 198.51.100.2 55555 443\r\n"
                    b"GET /chain HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Proto: custom\r\nConnection: close\r\n\r\n"
                )
                resp = b""
                while True:
                    c = s.recv(4096)
                    if not c:
                        break
                    resp += c
                assert b"200 OK" in resp, resp
            c_rec = up_plain.records[-1]
            assert c_rec["pp_line"] == "PROXY TCP4 203.0.113.5 198.51.100.2 55555 443\r\n", c_rec
            assert c_rec["headers"]["x-forwarded-for"] == "203.0.113.5", c_rec
            assert c_rec["headers"]["x-forwarded-proto"] == "custom", c_rec
        finally:
            stop_server(proc)

        # 3. Unix downstream listener -> skips XFF + emits PROXY UNKNOWN\r\n
        conf3 = tmp / "unix_down.conf"
        conf3.write_text(
            f"listen:\n  type: unix\n  port: {u_down_path}\n"
            "proxy.timeout.keepalive: 0\n"
            "proxy.proxy-protocol: ON\n"
            "hosts:\n"
            "  localhost:\n"
            "    paths:\n"
            "      /:\n"
            f"        proxy.reverse.url: http://127.0.0.1:{up_plain.port}\n"
        )
        proc = start_server(binary, conf3)
        try:
            wait_unix(u_down_path)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(u_down_path)
                s.sendall(b"GET /u HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                resp = b""
                while True:
                    c = s.recv(4096)
                    if not c:
                        break
                    resp += c
                assert b"200 OK" in resp, resp
            u_down_rec = up_plain.records[-1]
            assert u_down_rec["pp_line"] == "PROXY UNKNOWN\r\n", u_down_rec
            assert "x-forwarded-for" not in u_down_rec["headers"], u_down_rec
            assert u_down_rec["headers"]["via"] == "1.1 localhost", u_down_rec
        finally:
            stop_server(proc)
        print("live standalone E2E (H1, H2 TLS, Unix, inbound/outbound PROXY, pool isolation) passed")
    finally:
        up_plain.stop()
        up_tls.stop()
        up_unix.stop()


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <silly-server-binary>")
    binary = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="silly-fwd-e2e-") as td:
        tmp = Path(td)
        interposer = compile_interposer(tmp)
        run_syscall_perf_gate(binary, interposer, tmp)
        run_live_e2e(binary, tmp)


if __name__ == "__main__":
    main()
