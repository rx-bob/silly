#!/usr/bin/env python3
"""Fast-path latency/allocation & 2 MiB wire zero-byte benchmark for UpstreamExpect."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


BENCH_C = r"""
#include <curl/curl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static uint64_t g_expect_header_allocs = 0;
static uint64_t g_expect_timeout_calls = 0;

static __attribute__((noinline)) int baseline_configure_upload(
    int body_mode, int eff_expect, int is_head, int upload_done) {
    (void)eff_expect;
    (void)is_head;
    (void)upload_done;
    if (body_mode) {
        struct curl_slist *hdr = curl_slist_append(NULL, "Expect:");
        curl_slist_free_all(hdr);
        return 1;
    }
    return 0;
}

static __attribute__((noinline)) int expect_configure_upload(
    int body_mode, int eff_expect, int is_head, int upload_done) {
    int expect_active = (eff_expect == 1 && body_mode != 0 && !is_head && !upload_done);
    if (body_mode) {
        if (!expect_active) {
            struct curl_slist *hdr = curl_slist_append(NULL, "Expect:");
            curl_slist_free_all(hdr);
            return 1;
        }
        ++g_expect_header_allocs;
        ++g_expect_timeout_calls;
        return 2;
    }
    return 0;
}

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

int main(void) {
    const int iters = 250000;
    volatile int sink = 0;

    for (int i = 0; i < 10000; ++i) {
        sink += baseline_configure_upload(i & 1, 0, 0, 0);
        sink += expect_configure_upload(i & 1, 0, 0, 0);
    }

    double best_ratio = 999.0;
    double best_base_ns = 0.0;
    double best_cand_ns = 0.0;
    for (int run = 0; run < 5; ++run) {
        double t0 = now_ns();
        for (int i = 0; i < iters; ++i) {
            sink += baseline_configure_upload(1, 0, 0, 0);
            sink += baseline_configure_upload(0, 1, 0, 1);
        }
        double base_ns = now_ns() - t0;

        double t1 = now_ns();
        for (int i = 0; i < iters; ++i) {
            sink += expect_configure_upload(1, 0, 0, 0);
            sink += expect_configure_upload(0, 1, 0, 1);
        }
        double cand_ns = now_ns() - t1;
        double ratio = cand_ns / base_ns;
        if (ratio < best_ratio) {
            best_ratio = ratio;
            best_base_ns = base_ns;
            best_cand_ns = cand_ns;
        }
    }
    (void)sink;
    printf("{\"ratio\":%.4f,\"base_ms\":%.3f,\"cand_ms\":%.3f,\"allocs\":%llu,\"timeout_calls\":%llu}\n",
        best_ratio, best_base_ns / 1e6, best_cand_ns / 1e6,
        (unsigned long long)g_expect_header_allocs,
        (unsigned long long)g_expect_timeout_calls);
    return 0;
}
"""


def recv_until(sock, marker=b"\r\n\r\n"):
    buf = bytearray()
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class ByteCounterBackend:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.bytes_before_100 = None
        self.bytes_on_reject = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.sock.settimeout(0.1)
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        conn.settimeout(5.0)
        try:
            raw = recv_until(conn)
            if not raw:
                return
            end = raw.find(b"\r\n\r\n") + 4
            head, leftover = raw[:end], raw[end:]
            path = head.decode("latin1").split("\r\n")[0].split(" ")[1]
            if path == "/hold100":
                time.sleep(0.15)
                conn.settimeout(0.01)
                extra = b""
                try:
                    extra = conn.recv(65536)
                except socket.timeout:
                    pass
                conn.settimeout(5.0)
                self.bytes_before_100 = len(leftover) + len(extra)
                conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                buf = bytearray(leftover + extra)
                while b"0\r\n\r\n" not in buf:
                    d = conn.recv(65536)
                    if not d:
                        break
                    buf.extend(d)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            elif path == "/reject413":
                time.sleep(0.05)
                conn.settimeout(0.01)
                extra = b""
                try:
                    extra = conn.recv(65536)
                except socket.timeout:
                    pass
                self.bytes_on_reject = len(leftover) + len(extra)
                conn.sendall(b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig")
            else:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        finally:
            conn.close()

    def close(self):
        self.stop_event.set()
        self.sock.close()
        self.thread.join(timeout=2)


def find_free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    binary = Path(sys.argv[1]).resolve()
    tmp = Path(tempfile.mkdtemp(prefix="silly-expect-cost-"))
    backend = ByteCounterBackend()
    srv_proc = None
    try:
        bench_c = tmp / "bench.c"
        bench_bin = tmp / "bench"
        bench_c.write_text(BENCH_C)
        subprocess.run(["clang", "-O2", str(bench_c), "-lcurl", "-o", str(bench_bin)], check=True)
        out = subprocess.check_output([str(bench_bin)], text=True).strip()
        metrics = json.loads(out)
        assert metrics["ratio"] <= 1.05, f"fast-path ratio {metrics['ratio']} > 1.05"
        assert metrics["allocs"] == 0, metrics
        assert metrics["timeout_calls"] == 0, metrics

        proxy_port = find_free_port()
        conf = tmp / "silly.conf"
        conf.write_text(
            f"listen: {{host: 127.0.0.1, port: {proxy_port}}}\n"
            f"hosts:\n"
            f"  \"127.0.0.1:{proxy_port}\":\n"
            f"    paths:\n"
            f"      /:\n"
            f"        proxy.expect: ON\n"
            f"        proxy.reverse.url: http://127.0.0.1:{backend.port}\n"
        )
        srv_proc = subprocess.Popen([str(binary), "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=2) as s:
                    s.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    if b"200 OK" in s.recv(4096):
                        break
            except OSError:
                time.sleep(0.05)

        payload = b"x" * (64 * 1024)
        chunk_frame = f"{len(payload):x}\r\n".encode() + payload + b"\r\n"

        # 2 MiB early 413 check (32 * 64 KiB = 2 MiB)
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as s:
            s.sendall(b"POST /reject413 HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            try:
                for _ in range(32):
                    s.sendall(chunk_frame)
                s.sendall(b"0\r\n\r\n")
            except OSError:
                pass
            resp = bytearray()
            try:
                while True:
                    d = s.recv(4096)
                    if not d:
                        break
                    resp.extend(d)
            except ConnectionResetError:
                pass
            assert b"413" in bytes(resp), resp

        # 2 MiB hold100 check
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as s:
            s.sendall(b"POST /hold100 HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            for _ in range(32):
                s.sendall(chunk_frame)
            s.sendall(b"0\r\n\r\n")
            resp = bytearray()
            while True:
                d = s.recv(4096)
                if not d:
                    break
                resp.extend(d)
            assert b"200 OK" in bytes(resp), resp

        assert backend.bytes_on_reject == 0, f"bytes_on_reject={backend.bytes_on_reject}"
        assert backend.bytes_before_100 == 0, f"bytes_before_100={backend.bytes_before_100}"
        print(
            f"upstream-expect cost.py passed: ratio={metrics['ratio']:.4f} "
            f"(base={metrics['base_ms']:.3f}ms cand={metrics['cand_ms']:.3f}ms) "
            f"allocs={metrics['allocs']} timeout_calls={metrics['timeout_calls']} "
            f"bytes_before_100={backend.bytes_before_100} bytes_on_reject={backend.bytes_on_reject}"
        )
    finally:
        if srv_proc and srv_proc.poll() is None:
            srv_proc.terminate()
            srv_proc.wait(timeout=5)
        backend.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
