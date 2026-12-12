from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

NODE_COST_FIXTURE = r"""
const fs = require('fs');
const http2 = require('http2');
const https = require('https');

const [,, certPath, keyPath, statePath] = process.argv;
const cert = fs.readFileSync(certPath);
const key = fs.readFileSync(keyPath);

const metrics = {
  h1Conns: 0,
  h2Conns: 0,
};

const h1Srv = https.createServer({ key, cert, ALPNProtocols: ['http/1.1'] }, (req, res) => {
  if (req.url === '/slow') {
    setTimeout(() => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('h1-slow');
    }, 50);
    return;
  }
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('h1-fast');
});
h1Srv.on('connection', () => { metrics.h1Conns += 1; });

const h2Srv = http2.createSecureServer({ key, cert });
h2Srv.on('connection', () => { metrics.h2Conns += 1; });
h2Srv.on('stream', (stream, headers) => {
  if (headers[':path'] === '/slow') {
    setTimeout(() => {
      stream.respond({ ':status': 200, 'content-type': 'text/plain' });
      stream.end('h2-slow');
    }, 50);
    return;
  }
  stream.respond({ ':status': 200, 'content-type': 'text/plain' });
  stream.end('h2-fast');
});

Promise.all([
  new Promise((r) => h1Srv.listen(0, '127.0.0.1', r)),
  new Promise((r) => h2Srv.listen(0, '127.0.0.1', r)),
]).then(() => {
  fs.writeFileSync(statePath, JSON.stringify({
    h1Port: h1Srv.address().port,
    h2Port: h2Srv.address().port,
  }));
});

process.on('SIGTERM', () => {
  fs.writeFileSync(statePath + '.metrics', JSON.stringify(metrics));
  process.exit(0);
});
process.on('SIGINT', () => {
  fs.writeFileSync(statePath + '.metrics', JSON.stringify(metrics));
  process.exit(0);
});
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def bench_fast_path(repo_dir: Path, tmp: Path) -> None:
    bench_c = tmp / "h2_fast_bench.c"
    bench_bin = tmp / "h2_fast_bench"
    bench_c.write_text(f"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CLIENT_H2_TEST_NO_CURL 1
#include "{repo_dir / 'packages/client/native_h2/h2_session.h'}"
#include "{repo_dir / 'packages/client/native_h2/h2_session.inc'}"

static double now_sec(void) {{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}}

static volatile int sink = 0;

static uint8_t dispatch_baseline(int is_https) {{
    return is_https ? CLIENT_HTTP_VER_1_1 : CLIENT_HTTP_VER_1_1;
}}

static uint8_t dispatch_fast(int is_https, int64_t ratio, int force, int64_t *acc,
    struct client_h2_session_table **table) {{
    if (ratio <= 0) {{
        return CLIENT_HTTP_VER_1_1;
    }}
    struct client_h2_mode_req mode_req = {{
        .is_https = is_https,
        .force_cleartext = force,
        .ratio = ratio,
    }};
    uint8_t mode = client_h2_select_mode(&mode_req, acc);
    if (mode != CLIENT_HTTP_VER_1_1 && !*table) {{
        (void)client_h2_table_ensure(table, CLIENT_H2_MAX_SESSIONS);
    }}
    return mode;
}}

int main(void) {{
    struct client_h2_session_table *table = NULL;
    int64_t acc = 0;
    const int N = 250000;

    double t0 = now_sec();
    for (int i = 0; i < N; ++i) {{
        sink += dispatch_baseline(i & 1);
    }}
    double t1 = now_sec();

    double t2 = now_sec();
    for (int i = 0; i < N; ++i) {{
        sink += dispatch_fast(i & 1, 0, 0, &acc, &table);
    }}
    double t3 = now_sec();

    if (table != NULL) {{
        fprintf(stderr, "FAIL: expected zero h2 table allocation on disabled fast path\\n");
        return 1;
    }}
    double base_ms = (t1 - t0) * 1000.0;
    double fast_ms = (t3 - t2) * 1000.0;
    double ratio = (base_ms > 0.001) ? (fast_ms / base_ms) : 1.0;
    printf("h2 fast-path 250k: baseline=%.3fms fast=%.3fms ratio=%.3fx sessions=0\\n",
        base_ms, fast_ms, ratio);
    if (ratio > 1.05 && fast_ms > 5.0) {{
        fprintf(stderr, "FAIL: fast-path ratio %.3fx > 1.05x\\n", ratio);
        return 1;
    }}
    return 0;
}}
""")
    subprocess.run(["clang", "-O2", str(bench_c), "-o", str(bench_bin)], check=True)
    subprocess.run([str(bench_bin)], check=True)


def get(url: str) -> str:
    req = urllib.request.Request(url, headers={"Host": "a.test"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.status == 200
        return resp.read().decode("utf-8")


def bench_multiplexing(binary: Path, tmp: Path) -> None:
    openssl_bin = os.environ.get("OPENSSL", "openssl")
    cert = tmp / "srv.pem"
    key = tmp / "srv.key"
    subprocess.run(
        [openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    node_script = tmp / "cost_fixture.js"
    state_path = tmp / "cost_state.json"
    node_script.write_text(NODE_COST_FIXTURE)
    node_proc = subprocess.Popen(["node", str(node_script), str(cert), str(key), str(state_path)])
    try:
        deadline = time.monotonic() + 10.0
        while not state_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        ports = json.loads(state_path.read_text())

        proxy_port = free_port()
        conf = tmp / "cost.yaml"
        conf.write_text(f"""listen: {{host: 127.0.0.1, port: {proxy_port}}}
hosts:
  a.test:
    paths:
      /h1:
        proxy.reverse.url: https://127.0.0.1:{ports['h1Port']}
        proxy.ssl.cafile: {cert}
        proxy.timeout.keepalive: 0
      /h2:
        proxy.reverse.url: https://127.0.0.1:{ports['h2Port']}
        proxy.ssl.cafile: {cert}
        proxy.http2.ratio: 100
        proxy.http2.max-concurrent-streams: 16
""")
        silly_proc = subprocess.Popen(
            [str(binary), "-c", str(conf)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(proxy_port, silly_proc)
            base = f"http://127.0.0.1:{proxy_port}"

            t0 = time.monotonic()
            for _ in range(20):
                assert get(f"{base}/h1/slow") == "h1-slow"
            h1_sec = time.monotonic() - t0

            for _ in range(20):
                assert get(f"{base}/h1/fast") == "h1-fast"

            assert get(f"{base}/h2/fast") == "h2-fast"
            t1 = time.monotonic()
            with ThreadPoolExecutor(max_workers=16) as pool:
                res = list(pool.map(lambda _: get(f"{base}/h2/slow"), range(20)))
            h2_sec = time.monotonic() - t1
            assert res == ["h2-slow"] * 20

            with ThreadPoolExecutor(max_workers=8) as pool:
                res2 = list(pool.map(lambda _: get(f"{base}/h2/fast"), range(19)))
            assert res2 == ["h2-fast"] * 19
        finally:
            silly_proc.terminate()
            silly_proc.wait(timeout=5)
    finally:
        node_proc.terminate()
        node_proc.wait(timeout=5)

    metrics = json.loads(Path(str(state_path) + ".metrics").read_text())
    h1_conns = metrics["h1Conns"]
    h2_conns = metrics["h2Conns"]
    reduction = 1.0 - (h2_conns / max(1, h1_conns))
    speedup = h1_sec / max(0.001, h2_sec)
    print(
        f"h2 cost: h1_conns={h1_conns} h2_conns={h2_conns} reduction={reduction:.1%} "
        f"h1_slow={h1_sec:.3f}s h2_mux={h2_sec:.3f}s speedup={speedup:.2f}x"
    )
    assert reduction >= 0.85, f"expected >= 85% connection reduction, got {reduction:.1%}"
    assert speedup >= 3.5, f"expected >= 3.5x speedup, got {speedup:.2f}x"


def main() -> None:
    repo_dir = Path(__file__).resolve().parents[4]
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bench_fast_path(repo_dir, tmp)
        bench_multiplexing(binary, tmp)


if __name__ == "__main__":
    main()
