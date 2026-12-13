#!/usr/bin/env python3
"""Baseline (5d67f6a) vs candidate (-O2) throughput, latency, RSS, spin, and shutdown gates."""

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

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "5d67f6a"

NODE_BENCH_SCRIPT = r"""
const fs = require('fs');
const http = require('http');
const http2 = require('http2');

const mode = process.argv[2];

if (mode === 'upstream') {
  const statePath = process.argv[3];
  const srv = http.createServer((req, res) => {
    if (req.method === 'POST') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks);
        res.writeHead(200, { 'content-length': String(body.length) });
        res.end(body);
      });
      return;
    }
    res.writeHead(200, { 'content-length': '2' });
    res.end('ok');
  });
  srv.keepAliveTimeout = 60000;
  srv.listen(0, '127.0.0.1', () => {
    fs.writeFileSync(statePath, JSON.stringify({ port: srv.address().port }));
  });
  process.on('SIGTERM', () => process.exit(0));
} else if (mode === 'bench') {
  const [,,, baseH1Str, baseH2Str, candH1Str, candH2Str, countStr] = process.argv;
  const baseH1 = parseInt(baseH1Str, 10);
  const baseH2 = parseInt(baseH2Str, 10);
  const candH1 = parseInt(candH1Str, 10);
  const candH2 = parseInt(candH2Str, 10);
  const count = parseInt(countStr, 10);
  const payload = Buffer.alloc(1024, 0x61);

  function stats(latenciesNs) {
    const sorted = [...latenciesNs].sort((a, b) => a - b);
    const p50 = sorted[Math.floor(sorted.length * 0.50)] / 1e6;
    const p95 = sorted[Math.floor(sorted.length * 0.95)] / 1e6;
    const totalSec = latenciesNs.reduce((a, b) => a + b, 0) / 1e9;
    return { p50_ms: p50, p95_ms: p95, rps: latenciesNs.length / totalSec };
  }

  async function runH1(port, host, method, n) {
    const agent = new http.Agent({ keepAlive: true, maxSockets: 4 });
    const lats = [];
    const workers = 4;
    const perWorker = Math.ceil(n / workers);
    await Promise.all(Array.from({ length: workers }, async () => {
      for (let i = 0; i < perWorker; i++) {
        const t0 = process.hrtime.bigint();
        await new Promise((resolve, reject) => {
          const req = http.request({
            host: '127.0.0.1',
            port,
            method,
            path: method === 'POST' ? '/post' : '/get',
            headers: method === 'POST'
              ? { Host: host, 'Content-Length': payload.length }
              : { Host: host },
            agent,
          }, (res) => {
            res.resume();
            res.on('end', () => {
              if (res.statusCode !== 200) reject(new Error(`H1 ${method} ${res.statusCode}`));
              else resolve();
            });
          });
          req.on('error', reject);
          if (method === 'POST') req.write(payload);
          req.end();
        });
        lats.push(Number(process.hrtime.bigint() - t0));
      }
    }));
    agent.destroy();
    return lats;
  }

  async function runH2(port, host, method, n) {
    const sess = http2.connect(`https://127.0.0.1:${port}`, { rejectUnauthorized: false });
    await new Promise((resolve, reject) => {
      sess.once('remoteSettings', resolve);
      sess.once('error', reject);
    });
    const lats = [];
    const workers = 2;
    const perWorker = Math.ceil(n / workers);
    await Promise.all(Array.from({ length: workers }, async () => {
      for (let i = 0; i < perWorker; i++) {
        const t0 = process.hrtime.bigint();
        await new Promise((resolve, reject) => {
          const hdrs = {
            ':method': method,
            ':scheme': 'https',
            ':authority': host,
            ':path': method === 'POST' ? '/post' : '/get',
          };
          if (method === 'POST') hdrs['content-length'] = String(payload.length);
          const st = sess.request(hdrs);
          let status = 0;
          st.on('response', (h) => { status = h[':status']; });
          st.resume();
          st.on('end', () => {
            if (status !== 200) reject(new Error(`H2 ${method} ${status}`));
            else resolve();
          });
          st.on('error', reject);
          if (method === 'POST') st.write(payload);
          st.end();
        });
        lats.push(Number(process.hrtime.bigint() - t0));
      }
    }));
    sess.close();
    return lats;
  }

  (async () => {
    // Warmup both baseline and candidate before interleaved timed rounds
    await runH1(baseH1, 'bench.test', 'GET', 40);
    await runH1(candH1, 'bench.test', 'GET', 40);
    await runH1(candH1, 'bench-on.test', 'GET', 20);
    await runH1(baseH1, 'bench.test', 'POST', 40);
    await runH1(candH1, 'bench.test', 'POST', 40);
    await runH2(baseH2, 'bench.test', 'GET', 40);
    await runH2(candH2, 'bench.test', 'GET', 40);
    await runH2(candH2, 'bench-on.test', 'GET', 20);
    await runH2(baseH2, 'bench.test', 'POST', 40);
    await runH2(candH2, 'bench.test', 'POST', 40);

    const rounds = [];
    for (let r = 0; r < 5; r++) {
      const bH1Get = stats(await runH1(baseH1, 'bench.test', 'GET', count));
      const cH1Get = stats(await runH1(candH1, 'bench.test', 'GET', count));
      const cH1GetOn = stats(await runH1(candH1, 'bench-on.test', 'GET', count));
      const bH1Post = stats(await runH1(baseH1, 'bench.test', 'POST', count));
      const cH1Post = stats(await runH1(candH1, 'bench.test', 'POST', count));
      const bH2Get = stats(await runH2(baseH2, 'bench.test', 'GET', count));
      const cH2Get = stats(await runH2(candH2, 'bench.test', 'GET', count));
      const cH2GetOn = stats(await runH2(candH2, 'bench-on.test', 'GET', count));
      const bH2Post = stats(await runH2(baseH2, 'bench.test', 'POST', count));
      const cH2Post = stats(await runH2(candH2, 'bench.test', 'POST', count));
      rounds.push({
        base: { h1_get: bH1Get, h1_post: bH1Post, h2_get: bH2Get, h2_post: bH2Post },
        cand_off: { h1_get: cH1Get, h1_post: cH1Post, h2_get: cH2Get, h2_post: cH2Post },
        cand_on: { h1_get: cH1GetOn, h2_get: cH2GetOn },
      });
    }
    console.log(JSON.stringify(rounds));
  })().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
"""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"process exited early with {proc.returncode}: {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def get_rss_kb(pid: int) -> int:
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out)


def get_cpu_sec(pid: int) -> float:
    out = subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True).strip()
    parts = out.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60.0 + float(parts[1])
    if len(parts) == 3:
        return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
    return float(out)


def build_baseline(tmp: Path) -> Path:
    wt_dir = Path(tempfile.mkdtemp(prefix="silly-rt-base-", dir="/tmp"))
    out_bin = tmp / "silly-server-base"
    try:
        subprocess.run(
            ["git", "worktree", "add", "--detach", str(wt_dir), BASE_COMMIT],
            cwd=ROOT, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if not (wt_dir / "vendors/quill/quill.goose").exists():
            shutil.rmtree(wt_dir / "vendors", ignore_errors=True)
            (wt_dir / "vendors").symlink_to(ROOT / "vendors")
        subprocess.run(
            ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-O2", "-o", str(out_bin)],
            cwd=wt_dir, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return out_bin
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(wt_dir)],
            cwd=ROOT, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        shutil.rmtree(wt_dir, ignore_errors=True)


def run_ab_bench(
    base_bin: Path, cand_bin: Path, up_port: int, cert: Path, key: Path, node_script: Path, tmp: Path
) -> list[dict]:
    base_h1, base_h2 = free_port(), free_port()
    cand_h1, cand_h2 = free_port(), free_port()

    base_hosts = f"""hosts:
  bench.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_port}
"""
    cand_hosts = f"""hosts:
  bench.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_port}
        proxy.tunnel: OFF
  bench-on.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_port}
        proxy.tunnel: ON
"""
    configs = [
        (base_bin, tmp / "base_h1.yaml", f"listen:\n  host: 127.0.0.1\n  port: {base_h1}\n" + base_hosts, base_h1),
        (
            base_bin, tmp / "base_h2.yaml",
            f"listen:\n  host: 127.0.0.1\n  port: {base_h2}\n  ssl:\n"
            f"    certificate-file: {cert}\n    key-file: {key}\n" + base_hosts,
            base_h2,
        ),
        (cand_bin, tmp / "cand_h1.yaml", f"listen:\n  host: 127.0.0.1\n  port: {cand_h1}\n" + cand_hosts, cand_h1),
        (
            cand_bin, tmp / "cand_h2.yaml",
            f"listen:\n  host: 127.0.0.1\n  port: {cand_h2}\n  ssl:\n"
            f"    certificate-file: {cert}\n    key-file: {key}\n" + cand_hosts,
            cand_h2,
        ),
    ]
    procs = []
    try:
        for bin_path, conf_path, content, port in configs:
            conf_path.write_text(content)
            p = subprocess.Popen([str(bin_path), "-c", str(conf_path)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            procs.append((p, port))
        for p, port in procs:
            wait_port(port, p)

        res = subprocess.run(
            ["node", str(node_script), "bench", str(base_h1), str(base_h2), str(cand_h1), str(cand_h2), "100"],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"bench failed:\n{res.stdout}\n{res.stderr}")
        return json.loads(res.stdout)
    finally:
        for p, _ in procs:
            p.terminate()
        for p, _ in procs:
            try:
                p.wait(timeout=1)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)


def bench_tunnel_rss_and_shutdown(cand_bin: Path, tmp: Path) -> None:
    total_bytes = 1024 * 1024  # 1 MiB
    stop_flag = False

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(16)
    up_port = srv_sock.getsockname()[1]

    def slow_echo_upstream() -> None:
        while not stop_flag:
            try:
                srv_sock.settimeout(0.2)
                conn, _ = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                buf = bytearray()
                while b"\r\n\r\n" not in buf:
                    c = conn.recv(4096)
                    if not c:
                        break
                    buf.extend(c)
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                idx = buf.find(b"\r\n\r\n")
                if idx >= 0 and len(buf) > idx + 4:
                    conn.sendall(bytes(buf[idx + 4 :]))
                while True:
                    chunk = conn.recv(16384)
                    if not chunk:
                        break
                    time.sleep(0.004)
                    conn.sendall(chunk)
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=slow_echo_upstream, daemon=True)
    t.start()

    proxy_port = free_port()
    conf = tmp / "tunnel_rss.yaml"
    conf.write_text(f"""listen:
  host: 127.0.0.1
  port: {proxy_port}
hosts:
  tunnel.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_port}
        proxy.tunnel: ON
""")
    proc = subprocess.Popen(
        [str(cand_bin), "-c", str(conf)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        wait_port(proxy_port, proc)
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
            s.sendall(b"CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\n")
            head = bytearray()
            while b"\r\n\r\n" not in head:
                head.extend(s.recv(4096))
            s.sendall(b"warm")
            while len(head) < head.find(b"\r\n\r\n") + 8:
                head.extend(s.recv(4096))

        base_rss = get_rss_kb(proc.pid)
        cpu_before = get_cpu_sec(proc.pid)
        peak_rss = base_rss

        payload = b"X" * total_bytes
        received = 0
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=15) as s:
            s.sendall(b"CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\n")
            head = bytearray()
            while b"\r\n\r\n" not in head:
                head.extend(s.recv(4096))
            received += len(head) - (head.find(b"\r\n\r\n") + 4)

            def writer() -> None:
                for off in range(0, total_bytes, 32768):
                    s.sendall(payload[off : off + 32768])

            wt = threading.Thread(target=writer, daemon=True)
            wt.start()
            while received < total_bytes:
                chunk = s.recv(16384)
                if not chunk:
                    raise EOFError(f"tunnel closed early at {received}/{total_bytes}")
                received += len(chunk)
                rss_now = get_rss_kb(proc.pid)
                if rss_now > peak_rss:
                    peak_rss = rss_now
            wt.join(timeout=5)

        cpu_after = get_cpu_sec(proc.pid)
        rss_growth = peak_rss - base_rss
        cpu_delta = cpu_after - cpu_before
        print(f"1MiB slow-reader tunnel: base_rss={base_rss}KiB peak_rss={peak_rss}KiB growth={rss_growth}KiB cpu_delta={cpu_delta:.3f}s")
        assert rss_growth <= 64, f"RSS growth {rss_growth} KiB > 64 KiB"
        assert cpu_delta < 0.25, f"CPU delta {cpu_delta:.3f}s suggests busy-poll spin"

        t_term = time.monotonic()
        proc.terminate()
        proc.wait(timeout=2)
        shutdown_ms = (time.monotonic() - t_term) * 1000.0
        print(f"SIGTERM shutdown latency: {shutdown_ms:.1f}ms (limit 200ms)")
        assert shutdown_ms < 200.0, f"shutdown took {shutdown_ms:.1f}ms >= 200ms"
    finally:
        stop_flag = True
        srv_sock.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)


def main() -> None:
    cand_bin = Path(sys.argv[1]).resolve()
    openssl_bin = os.environ.get("OPENSSL", "openssl")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert = tmp / "srv.pem"
        key = tmp / "srv.key"
        subprocess.run(
            [openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "1",
             "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        node_script = tmp / "bench.js"
        node_script.write_text(NODE_BENCH_SCRIPT)
        up_state = tmp / "up.json"
        up_proc = subprocess.Popen(["node", str(node_script), "upstream", str(up_state)])
        try:
            deadline = time.monotonic() + 10.0
            while not up_state.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            up_port = json.loads(up_state.read_text())["port"]

            base_env = os.environ.get("SILLY_BASE_BIN")
            base_bin = Path(base_env) if (base_env and Path(base_env).is_file()) else build_baseline(tmp)

            rounds = run_ab_bench(base_bin, cand_bin, up_port, cert, key, node_script, tmp)

            for k in ("h1_get", "h1_post", "h2_get", "h2_post"):
                b_p50 = min(r["base"][k]["p50_ms"] for r in rounds)
                b_p95 = min(r["base"][k]["p95_ms"] for r in rounds)
                b_rps = max(r["base"][k]["rps"] for r in rounds)
                c_p50 = min(r["cand_off"][k]["p50_ms"] for r in rounds)
                c_p95 = min(r["cand_off"][k]["p95_ms"] for r in rounds)
                c_rps = max(r["cand_off"][k]["rps"] for r in rounds)
                ratio_p50 = c_p50 / max(b_p50, 0.05)
                print(
                    f"{k} (tunnel=OFF): base p50={b_p50:.3f}ms p95={b_p95:.3f}ms ({b_rps:.0f} rps) | "
                    f"cand p50={c_p50:.3f}ms p95={c_p95:.3f}ms ({c_rps:.0f} rps) | ratio p50={ratio_p50:.3f}x"
                )
                assert ratio_p50 <= 1.05 or c_p50 <= b_p50 + 0.5, f"{k} (OFF) p50 regression: {ratio_p50:.3f}x"

            for k in ("h1_get", "h2_get"):
                b_p50 = min(r["base"][k]["p50_ms"] for r in rounds)
                c_p50 = min(r["cand_on"][k]["p50_ms"] for r in rounds)
                c_p95 = min(r["cand_on"][k]["p95_ms"] for r in rounds)
                c_rps = max(r["cand_on"][k]["rps"] for r in rounds)
                ratio_p50 = c_p50 / max(b_p50, 0.05)
                print(
                    f"{k} (tunnel=ON):  base p50={b_p50:.3f}ms | "
                    f"cand p50={c_p50:.3f}ms p95={c_p95:.3f}ms ({c_rps:.0f} rps) | ratio p50={ratio_p50:.3f}x"
                )
                assert ratio_p50 <= 1.05 or c_p50 <= b_p50 + 0.5, f"{k} (ON) p50 regression: {ratio_p50:.3f}x"
        finally:
            up_proc.terminate()
            up_proc.wait(timeout=5)

        bench_tunnel_rss_and_shutdown(cand_bin, tmp)

    print("reverse-tunnel cost.py passed")


if __name__ == "__main__":
    main()
