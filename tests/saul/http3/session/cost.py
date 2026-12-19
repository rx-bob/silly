#!/usr/bin/env python3
"""Baseline (e6d33f0) vs candidate (-O2) throughput, latency, RSS, spin, and shutdown gates."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
BASE_COMMIT = "e6d33f0"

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
    const out = { base: {}, cand: {} };
    for (const [label, fn, bPort, cPort, method] of [
      ['h1_get', runH1, baseH1, candH1, 'GET'],
      ['h1_post', runH1, baseH1, candH1, 'POST'],
      ['h2_get', runH2, baseH2, candH2, 'GET'],
      ['h2_post', runH2, baseH2, candH2, 'POST'],
    ]) {
      await fn(bPort, 'bench.local', method, 10);
      await fn(cPort, 'bench.local', method, 10);
      const bLats = [];
      const cLats = [];
      for (let r = 0; r < 5; r++) {
        bLats.push(...await fn(bPort, 'bench.local', method, count));
        cLats.push(...await fn(cPort, 'bench.local', method, count));
      }
      out.base[label] = stats(bLats);
      out.cand[label] = stats(cLats);
    }
    console.log(JSON.stringify(out));
  })().catch((e) => { console.error(e); process.exit(1); });
}
"""


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_cert(tmpdir: Path) -> tuple[Path, Path]:
    cert = tmpdir / "cert.pem"
    key = tmpdir / "key.pem"
    openssl = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(key), "-out", str(cert),
        "-days", "1", "-nodes", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


def wait_tcp(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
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
        return int(parts[0]) * 60 + float(parts[1])
    if len(parts) == 3:
        return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
    return float(out)


def build_base_server(tmp: Path) -> Path:
    base_dir = tmp / "base_src"
    base_dir.mkdir()
    tar_path = tmp / "base.tar"
    with tar_path.open("wb") as f:
        subprocess.run(["git", "archive", BASE_COMMIT], cwd=ROOT, stdout=f, check=True)
    subprocess.run(["tar", "-xf", str(tar_path), "-C", str(base_dir)], check=True)
    shutil.rmtree(base_dir / "vendors", ignore_errors=True)
    (base_dir / "vendors").symlink_to(ROOT / "vendors")
    out_bin = tmp / "silly-server-base"
    subprocess.run(
        ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-O2", "-o", str(out_bin)],
        cwd=base_dir, check=True,
    )
    return out_bin


def write_tcp_proxy_cfg(path: Path, port: int, upstream_port: int,
                        cert: Path | None, key: Path | None,
                        quic_port: int | None = None) -> None:
    if quic_port is None:
        lines = [
            "listen:",
            "  host: 127.0.0.1",
            f"  port: {port}",
        ]
        if cert is not None and key is not None:
            lines.extend([
                "  ssl:",
                f"    certificate-file: {cert}",
                f"    key-file: {key}",
            ])
    else:
        assert cert is not None and key is not None
        lines = [
            "listen:",
            "  - type: tcp",
            "    host: 127.0.0.1",
            f"    port: {port}",
        ]
        if "h2" in path.name:
            lines.extend([
                "    ssl:",
                f"      certificate-file: {cert}",
                f"      key-file: {key}",
            ])
        lines.extend([
            "  - type: quic",
            "    host: 127.0.0.1",
            f"    port: {quic_port}",
            "    ssl:",
            f"      certificate-file: {cert}",
            f"      key-file: {key}",
        ])
    lines.extend([
        "hosts:",
        '  "bench.local":',
        "    paths:",
        '      "/":',
        f"        proxy.reverse.url: http://127.0.0.1:{upstream_port}",
    ])
    path.write_text("\n".join(lines) + "\n")


def run_ab_bench(label: str, base_bin: Path, cand_bin: Path, node_script: Path,
                 upstream_port: int, cert: Path, key: Path, tmp: Path,
                 with_idle_quic: bool) -> None:
    b_h1, b_h2 = pick_port(), pick_port()
    c_h1, c_h2 = pick_port(), pick_port()
    q_h2 = c_h2 if with_idle_quic else None

    b_h1_cfg = tmp / f"base_{label}_h1.yaml"
    b_h2_cfg = tmp / f"base_{label}_h2.yaml"
    c_h1_cfg = tmp / f"cand_{label}_h1.yaml"
    c_h2_cfg = tmp / f"cand_{label}_h2.yaml"
    write_tcp_proxy_cfg(b_h1_cfg, b_h1, upstream_port, None, None, None)
    write_tcp_proxy_cfg(b_h2_cfg, b_h2, upstream_port, cert, key, None)
    write_tcp_proxy_cfg(c_h1_cfg, c_h1, upstream_port, None, None, None)
    write_tcp_proxy_cfg(c_h2_cfg, c_h2, upstream_port, cert, key, q_h2)

    procs = [
        subprocess.Popen([str(base_bin), "-c", str(b_h1_cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        subprocess.Popen([str(base_bin), "-c", str(b_h2_cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        subprocess.Popen([str(cand_bin), "-c", str(c_h1_cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        subprocess.Popen([str(cand_bin), "-c", str(c_h2_cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
    ]
    try:
        wait_tcp(b_h1)
        wait_tcp(b_h2)
        wait_tcp(c_h1)
        wait_tcp(c_h2)
        res = subprocess.run(
            ["node", str(node_script), "bench",
             str(b_h1), str(b_h2), str(c_h1), str(c_h2), "80"],
            check=True, capture_output=True, text=True,
        )
        data = json.loads(res.stdout)
        for key_name in ("h1_get", "h1_post", "h2_get", "h2_post"):
            b_p50 = data["base"][key_name]["p50_ms"]
            c_p50 = data["cand"][key_name]["p50_ms"]
            ratio = c_p50 / b_p50 if b_p50 > 0 else 1.0
            delta_ms = c_p50 - b_p50
            print(f"[{label}] {key_name}: base={b_p50:.3f}ms cand={c_p50:.3f}ms ratio={ratio:.3f}x delta={delta_ms:+.3f}ms")
            assert ratio <= 1.05 or delta_ms <= 0.5, (
                f"[{label}] {key_name} regression: base={b_p50:.3f}ms cand={c_p50:.3f}ms"
            )
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


def run_h3_soak_and_drain(cand_bin: Path, cert: Path, key: Path, tmp: Path) -> None:
    docroot = tmp / "docroot"
    docroot.mkdir()
    (docroot / "index.html").write_text("x" * 1024)

    port = pick_port()
    cfg = tmp / "h3_soak.yaml"
    cfg.write_text(
        f"listen:\n"
        f"  - type: tcp\n"
        f"    host: 127.0.0.1\n"
        f"    port: {port}\n"
        f"    ssl:\n"
        f"      certificate-file: {cert}\n"
        f"      key-file: {key}\n"
        f"  - type: quic\n"
        f"    host: 127.0.0.1\n"
        f"    port: {port}\n"
        f"    ssl:\n"
        f"      certificate-file: {cert}\n"
        f"      key-file: {key}\n"
        f"http3-alt-svc: ON\n"
        f"hosts:\n"
        f'  "localhost:{port}":\n'
        f"    paths:\n"
        f'      "/":\n'
        f"        file.dir: {docroot}\n"
        f'  "localhost":\n'
        f"    paths:\n"
        f'      "/":\n'
        f"        file.dir: {docroot}\n"
    )

    fixture_bin = tmp / "h3_fixture"
    cpath = os.environ.get("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    lpath = os.environ.get("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    cmd = [
        "cc", "-O2",
        str(HERE / "fixture.c"), str(HERE / "fixture_client.c"),
        "-o", str(fixture_bin),
        "-lnghttp3", "-lngtcp2", "-lngtcp2_crypto_ossl", "-lssl", "-lcrypto",
    ]
    for p in cpath.split(":"):
        if p:
            cmd.extend(["-I", p])
    for p in lpath.split(":"):
        if p:
            cmd.extend(["-L", p])
    subprocess.run(cmd, check=True)

    proc = subprocess.Popen([str(cand_bin), "-c", str(cfg)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_tcp(port)
        time.sleep(0.2)
        # Warm up 256 cycles (2x 128 QuicConn slots) before baseline RSS
        for idx in range(256):
            for attempt in range(5):
                r = subprocess.run([str(fixture_bin), "127.0.0.1", str(port), "positive"],
                                   capture_output=True, text=True)
                if r.returncode == 0:
                    break
                if idx == 0 and attempt < 4:
                    time.sleep(0.2)
                    continue
                proc.terminate()
                out, err = proc.communicate(timeout=2)
                raise RuntimeError(f"h3_fixture failed (rc={r.returncode}): {r.stdout} {r.stderr}\nserver stderr:\n{err}")
        rss_before = get_rss_kb(proc.pid)
        for _ in range(200):
            subprocess.run([str(fixture_bin), "127.0.0.1", str(port), "positive"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        rss_after = get_rss_kb(proc.pid)
        rss_delta = rss_after - rss_before
        print(f"H3 200x 1KiB RSS: before={rss_before}KiB after={rss_after}KiB delta={rss_delta:+d}KiB (limit <=64KiB)")
        assert rss_delta <= 64, f"H3 RSS grew by {rss_delta}KiB > 64KiB"

        cpu0 = get_cpu_sec(proc.pid)
        time.sleep(2.0)
        cpu1 = get_cpu_sec(proc.pid)
        cpu_delta = cpu1 - cpu0
        print(f"H3 idle CPU delta (2s): {cpu_delta:.3f}s (limit <0.25s)")
        assert cpu_delta < 0.25, f"H3 idle CPU delta {cpu_delta:.3f}s >= 0.25s"

        t0 = time.monotonic()
        proc.terminate()
        rc = proc.wait(timeout=2)
        drain_ms = (time.monotonic() - t0) * 1000.0
        print(f"H3 idle SIGTERM drain: {drain_ms:.1f}ms rc={rc} (limit <200ms)")
        assert drain_ms < 200.0, f"H3 idle SIGTERM drain {drain_ms:.1f}ms >= 200ms"
    finally:
        if proc.poll() is None:
            proc.kill()


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: cost.py <path-to-silly-server>", file=sys.stderr)
        sys.exit(2)
    cand_bin = Path(sys.argv[1]).resolve()

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = gen_cert(tmp)
        node_script = tmp / "bench.js"
        node_script.write_text(NODE_BENCH_SCRIPT)
        state_path = tmp / "upstream.json"
        up_proc = subprocess.Popen(["node", str(node_script), "upstream", str(state_path)])
        try:
            deadline = time.monotonic() + 5.0
            while not state_path.exists():
                assert time.monotonic() < deadline, "upstream failed to start"
                time.sleep(0.05)
            upstream_port = json.loads(state_path.read_text())["port"]

            base_bin = build_base_server(tmp)
            run_ab_bench("tcp_h3_off", base_bin, cand_bin, node_script, upstream_port, cert, key, tmp, False)
            run_ab_bench("tcp_idle_quic", base_bin, cand_bin, node_script, upstream_port, cert, key, tmp, True)
            run_h3_soak_and_drain(cand_bin, cert, key, tmp)
        finally:
            up_proc.terminate()
            up_proc.wait(timeout=3)
    print("http3/session cost.py passed")


if __name__ == "__main__":
    main()
