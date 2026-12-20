#!/usr/bin/env python3
"""Baseline (e6fbf81) vs candidate (-O2) performance, isolation, RSS, CPU, and drain gates."""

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
ADMISSION_DIR = ROOT / "tests" / "saul" / "http3" / "admission"
SESSION_DIR = ROOT / "tests" / "saul" / "http3" / "session"
BASE_COMMIT = "e6fbf81d7fa7705a18985f87325f6cf31d9c525b"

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
          const headers = {
            ':method': method,
            ':scheme': 'https',
            ':authority': host,
            ':path': method === 'POST' ? '/post' : '/get',
          };
          if (method === 'POST') headers['content-length'] = String(payload.length);
          const req = sess.request(headers);
          let status = 0;
          req.on('response', (h) => { status = h[':status']; });
          req.resume();
          req.on('end', () => {
            if (status !== 200) reject(new Error(`H2 ${method} ${status}`));
            else resolve();
          });
          req.on('error', reject);
          if (method === 'POST') req.write(payload);
          req.end();
        });
        lats.push(Number(process.hrtime.bigint() - t0));
      }
    }));
    sess.close();
    return lats;
  }

  (async () => {
    const out = { base: {}, cand: {} };
    for (const [label, h1Port, h2Port] of [['base', baseH1, baseH2], ['cand', candH1, candH2]]) {
      await runH1(h1Port, `127.0.0.1:${h1Port}`, 'GET', 32);
      await runH1(h1Port, `127.0.0.1:${h1Port}`, 'POST', 32);
      await runH2(h2Port, `127.0.0.1:${h2Port}`, 'GET', 32);
      await runH2(h2Port, `127.0.0.1:${h2Port}`, 'POST', 32);
      const med = (arr) => [...arr].sort((a, b) => a.p50_ms - b.p50_ms)[1];
      const r1 = [], r2 = [], r3 = [], r4 = [];
      for (let r = 0; r < 3; r++) {
        r1.push(stats(await runH1(h1Port, `127.0.0.1:${h1Port}`, 'GET', count)));
        r2.push(stats(await runH1(h1Port, `127.0.0.1:${h1Port}`, 'POST', count)));
        r3.push(stats(await runH2(h2Port, `127.0.0.1:${h2Port}`, 'GET', count)));
        r4.push(stats(await runH2(h2Port, `127.0.0.1:${h2Port}`, 'POST', count)));
      }
      out[label].h1_get = med(r1);
      out[label].h1_post = med(r2);
      out[label].h2_get = med(r3);
      out[label].h2_post = med(r4);
    }
    console.log(JSON.stringify(out));
  })().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
"""


def pick_port() -> int:
    """Return an available ephemeral TCP/UDP port on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port: int, timeout: float = 5.0) -> None:
    """Wait until a TCP listener on 127.0.0.1:port accepts connections."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def get_rss_kb(pid: int) -> int:
    """Return resident set size in KiB for pid."""
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out)


def get_cpu_sec(pid: int) -> float:
    """Return cumulative user+system CPU seconds for pid."""
    out = subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True).strip()
    parts = out.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60.0 + float(parts[1])
    if len(parts) == 3:
        return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
    return float(out)


def gen_cert(tmp: Path) -> tuple[Path, Path]:
    """Generate a temporary self-signed RSA-2048 certificate."""
    cert = tmp / "cert.pem"
    key = tmp / "key.pem"
    openssl = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


def build_base_server(tmp: Path) -> Path:
    """Build baseline silly-server from BASE_COMMIT via git archive."""
    base_dir = tmp / "base_src"
    base_dir.mkdir()
    base_tar = tmp / "base.tar"
    with base_tar.open("wb") as f:
        subprocess.run(["git", "archive", BASE_COMMIT], cwd=ROOT, stdout=f, check=True)
    subprocess.run(["tar", "-xf", str(base_tar), "-C", str(base_dir)], check=True)
    shutil.rmtree(base_dir / "vendors", ignore_errors=True)
    (base_dir / "vendors").symlink_to(ROOT / "vendors")

    base_bin = tmp / "silly-server-base"
    env = os.environ.copy()
    env.setdefault("GOOSE_HOME", str(tmp / "goose_home"))
    Path(env["GOOSE_HOME"]).mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-O2", "-o", str(base_bin)],
        cwd=base_dir, env=env, check=True,
    )
    return base_bin


def build_fixture(tmp: Path) -> Path:
    """Compile fixture_flow.c against libngtcp2 + libnghttp3 + openssl@3."""
    fixture_bin = tmp / "h3_fixture_flow"
    cpath = os.environ.get("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    lpath = os.environ.get("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    cmd = [
        "cc", "-Wall", "-Wextra", "-Werror", "-std=c11",
        str(ADMISSION_DIR / "fixture_flow.c"), str(ADMISSION_DIR / "fixture_flow_drain.c"),
        str(SESSION_DIR / "fixture_client.c"), str(SESSION_DIR / "client" / "h3_ops.c"),
        "-o", str(fixture_bin),
        "-lnghttp3", "-lngtcp2", "-lngtcp2_crypto_ossl", "-lssl", "-lcrypto",
        *[f"-I{p}" for p in cpath.split(":") if p],
        *[f"-L{p}" for p in lpath.split(":") if p],
        *[f"-Wl,-rpath,{p}" for p in lpath.split(":") if p],
    ]
    subprocess.run(cmd, check=True)
    return fixture_bin


def build_session_fixture(tmp: Path) -> Path:
    """Compile session/fixture.c for light connection RSS checks."""
    fixture_bin = tmp / "h3_fixture"
    cpath = os.environ.get("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    lpath = os.environ.get("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    cmd = [
        "cc", "-Wall", "-Wextra", "-Werror", "-std=c11",
        str(SESSION_DIR / "fixture.c"), str(SESSION_DIR / "fixture_client.c"),
        str(SESSION_DIR / "client" / "h3_ops.c"),
        "-o", str(fixture_bin),
        "-lnghttp3", "-lngtcp2", "-lngtcp2_crypto_ossl", "-lssl", "-lcrypto",
        *[f"-I{p}" for p in cpath.split(":") if p],
        *[f"-L{p}" for p in lpath.split(":") if p],
        *[f"-Wl,-rpath,{p}" for p in lpath.split(":") if p],
    ]
    subprocess.run(cmd, check=True)
    return fixture_bin


def write_tcp_proxy_cfg(
    path: Path, port: int, upstream_port: int,
    cert: Path | None, key: Path | None, quic_port: int | None,
    extra: str = "",
) -> None:
    """Write a Silly TCP/QUIC reverse-proxy config."""
    ssl = f"    ssl:\n      certificate-file: {cert}\n      key-file: {key}\n" if cert else ""
    quic = f"  - type: quic\n    host: 127.0.0.1\n    port: {quic_port}\n{ssl}" if quic_port else ""
    alt = "http3-alt-svc: ON\n" if quic_port else ""
    path.write_text(
        f"listen:\n  - type: tcp\n    host: 127.0.0.1\n    port: {port}\n{ssl}{quic}{alt}{extra}"
        f'hosts:\n  "127.0.0.1:{port}":\n    paths:\n      "/":\n        proxy.reverse.url: "http://127.0.0.1:{upstream_port}"\n'
    )


def run_ab_bench(
    label: str, base_bin: Path, cand_bin: Path, node_script: Path,
    upstream_port: int, cert: Path, key: Path, tmp: Path,
    saturate_fixture: Path | None = None,
) -> None:
    """Run A/B H1/H2 GET/POST benchmark, optionally under HTTP/3 saturation."""
    b_h1, b_h2, c_h1, c_h2 = pick_port(), pick_port(), pick_port(), pick_port()
    extra_cand = "max-quic-connections: 4\n" if saturate_fixture else ""
    cfgs = [
        (base_bin, tmp / f"base_{label}_h1.yaml", b_h1, None, None, None, ""),
        (base_bin, tmp / f"base_{label}_h2.yaml", b_h2, cert, key, None, ""),
        (cand_bin, tmp / f"cand_{label}_h1.yaml", c_h1, None, None, None, extra_cand),
        (cand_bin, tmp / f"cand_{label}_h2.yaml", c_h2, cert, key, c_h2 if saturate_fixture else None, extra_cand),
    ]
    for _, cfg_p, p, c, k, qp, ex in cfgs:
        write_tcp_proxy_cfg(cfg_p, p, upstream_port, c, k, qp, ex)
    procs = [
        subprocess.Popen([str(b), "-c", str(cfg_p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for b, cfg_p, *_ in cfgs
    ]
    stop_sat = False
    sat_proc = None
    try:
        for p in (b_h1, b_h2, c_h1, c_h2):
            wait_tcp(p)
        time.sleep(0.2)
        if saturate_fixture is not None:
            # Verify full TCP connections are reachable while QUIC max-quic-connections (4) is saturated.
            sat_proc = subprocess.Popen(
                [str(saturate_fixture), "hold_idle", "127.0.0.1", str(c_h2), "4"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            assert sat_proc.stdout.readline().strip() == "READY", "hold_idle saturation failed"
            conns = [socket.create_connection(("127.0.0.1", c_h1), timeout=2.0) for _ in range(48)]
            for s in conns:
                s.close()

        res = subprocess.run(
            ["node", str(node_script), "bench", str(b_h1), str(b_h2), str(c_h1), str(c_h2), "100"],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"node bench failed (rc={res.returncode}):\nstdout: {res.stdout}\nstderr: {res.stderr}")
        data = json.loads(res.stdout)
        for key_name in ("h1_get", "h1_post", "h2_get", "h2_post"):
            b_p50, c_p50 = data["base"][key_name]["p50_ms"], data["cand"][key_name]["p50_ms"]
            ratio = c_p50 / b_p50 if b_p50 > 0 else 1.0
            delta_ms = c_p50 - b_p50
            print(f"[{label}] {key_name}: base={b_p50:.3f}ms cand={c_p50:.3f}ms ratio={ratio:.3f}x delta={delta_ms:+.3f}ms")
            assert ratio <= 1.05 or delta_ms <= 0.5, (
                f"[{label}] {key_name} regression: base={b_p50:.3f}ms cand={c_p50:.3f}ms"
            )
    finally:
        if sat_proc is not None and sat_proc.poll() is None:
            sat_proc.terminate()
            sat_proc.wait(timeout=2)
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


def run_admission_gates(
    cand_bin: Path, fixture_bin: Path, sess_fixture_bin: Path, cert: Path, key: Path, tmp: Path
) -> None:
    """Run lazy idle-conn RSS, backpressure RSS, idle CPU, and idle/active SIGTERM drain gates."""
    docroot = tmp / "docroot"
    docroot.mkdir()
    (docroot / "index.html").write_text("x" * 1024)

    port = pick_port()
    cfg = tmp / "h3_gates.yaml"
    ssl = f"    ssl:\n      certificate-file: {cert}\n      key-file: {key}\n"
    host_blk = f'    paths:\n      "/":\n        file.dir: {docroot}\n'
    cfg.write_text(
        f"listen:\n  - type: tcp\n    host: 127.0.0.1\n    port: {port}\n{ssl}"
        f"  - type: quic\n    host: 127.0.0.1\n    port: {port}\n{ssl}"
        f"http3-alt-svc: ON\n"
        f"http3-input-window-size: 16384\n"
        f"http3-graceful-shutdown-timeout: 1500\n"
        f"max-quic-connections: 64\n"
        f'hosts:\n  "localhost:{port}":\n{host_blk}  "localhost":\n{host_blk}'
    )

    proc = subprocess.Popen([str(cand_bin), "-c", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_tcp(port)
        time.sleep(0.5)

        # Warm up allocator/TLS slabs before measuring per-connection RSS.
        for _ in range(16):
            subprocess.run(
                [str(sess_fixture_bin), "127.0.0.1", str(port), "positive"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

        # Gate 3: 32 concurrent idle QUIC connections held open simultaneously (RSS delta / 32 <= 32 KiB/conn).
        rss_before_idle = get_rss_kb(proc.pid)
        hold_proc = subprocess.Popen(
            [str(fixture_bin), "hold_idle", "127.0.0.1", str(port), "32"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = hold_proc.stdout.readline().strip()
        assert ready == "READY", f"hold_idle 32 failed: {ready!r} {hold_proc.stderr.read()}"
        rss_after_idle = get_rss_kb(proc.pid)
        hold_proc.stdin.close()
        assert hold_proc.wait(timeout=5) == 0
        per_conn_kb = (rss_after_idle - rss_before_idle) / 32.0
        print(f"H3 32 idle conns RSS: before={rss_before_idle}KiB after={rss_after_idle}KiB per_conn={per_conn_kb:.1f}KiB (limit <=64KiB)")
        assert per_conn_kb <= 64.0, f"H3 idle conn RSS {per_conn_kb:.1f}KiB > 64KiB"

        # Gate 4: Backpressure flood RSS against unconsumed 65536 window (RSS delta <= 256 KiB).
        rss_before_bp = get_rss_kb(proc.pid)
        r_bp = subprocess.run(
            [str(fixture_bin), "flow_window_stall_resume", "127.0.0.1", str(port), "49152"],
            capture_output=True, text=True,
        )
        assert r_bp.returncode == 0, f"flow_window_stall_resume failed (rc={r_bp.returncode}): {r_bp.stdout} {r_bp.stderr}"
        rss_after_bp = get_rss_kb(proc.pid)
        bp_delta = rss_after_bp - rss_before_bp
        print(f"H3 backpressure RSS: before={rss_before_bp}KiB after={rss_after_bp}KiB delta={bp_delta:+d}KiB (limit <=256KiB)")
        assert bp_delta <= 256, f"H3 backpressure RSS grew by {bp_delta}KiB > 256KiB"

        # Gate 5: Idle 2s CPU delta (< 0.25s).
        cpu0 = get_cpu_sec(proc.pid)
        time.sleep(2.0)
        cpu_delta = get_cpu_sec(proc.pid) - cpu0
        print(f"H3 idle CPU delta (2s): {cpu_delta:.3f}s (limit <0.25s)")
        assert cpu_delta < 0.25, f"H3 idle CPU delta {cpu_delta:.3f}s >= 0.25s"

        # Gate 6a: Idle SIGTERM drain (< 200ms, rc == 0).
        t0 = time.monotonic()
        proc.terminate()
        rc = proc.wait(timeout=2)
        drain_ms = (time.monotonic() - t0) * 1000.0
        print(f"H3 idle SIGTERM drain: {drain_ms:.1f}ms rc={rc} (limit <200ms)")
        assert rc == 0 and drain_ms < 200.0, f"H3 idle SIGTERM drain {drain_ms:.1f}ms rc={rc}"
    finally:
        if proc.poll() is None:
            proc.kill()

    # Gate 6b: Bounded active-stream SIGTERM drain (<= graceful_shutdown_timeout_ms + 200ms).
    proc2 = subprocess.Popen([str(cand_bin), "-c", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_tcp(port)
        time.sleep(0.2)
        fx = subprocess.Popen(
            [str(fixture_bin), "active_goaway_drain", "127.0.0.1", str(port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = fx.stdout.readline().strip()
        assert ready == "READY", f"active_goaway_drain not ready: {ready!r}"
        t0 = time.monotonic()
        proc2.terminate()
        out_fx, err_fx = fx.communicate(timeout=5)
        assert fx.returncode == 0, f"active_goaway_drain failed (rc={fx.returncode}): {out_fx} {err_fx}"
        rc2 = proc2.wait(timeout=3)
        active_ms = (time.monotonic() - t0) * 1000.0
        print(f"H3 active SIGTERM drain: {active_ms:.1f}ms rc={rc2} (limit <=1700ms)")
        assert rc2 == 0 and active_ms <= 1700.0, f"H3 active drain {active_ms:.1f}ms rc={rc2}"
    finally:
        if proc2.poll() is None:
            proc2.kill()


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: cost.py <path-to-silly-server>", file=sys.stderr)
        sys.exit(2)
    cand_bin = Path(sys.argv[1]).resolve()

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = gen_cert(tmp)
        fixture_bin = build_fixture(tmp)
        sess_fixture_bin = build_session_fixture(tmp)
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
            run_ab_bench("tcp_h3_off", base_bin, cand_bin, node_script, upstream_port, cert, key, tmp, None)
            run_ab_bench("tcp_under_h3_qpack_sched_load", base_bin, cand_bin, node_script, upstream_port, cert, key, tmp, fixture_bin)
            run_admission_gates(cand_bin, fixture_bin, sess_fixture_bin, cert, key, tmp)
        finally:
            up_proc.terminate()
            up_proc.wait(timeout=3)
    print("http3/priority cost.py passed")


if __name__ == "__main__":
    main()
