#!/usr/bin/env python3
"""Latency, RSS, idle-CPU, and shutdown-flush gates for AccessLogTelemetry."""

import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]

NODE_BENCH = r"""
const http = require('http');
const port = parseInt(process.argv[1], 10);
const count = parseInt(process.argv[2], 10);

async function main() {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const lats = [];
  for (let i = 0; i < count; i++) {
    const t0 = process.hrtime.bigint();
    await new Promise((resolve, reject) => {
      const req = http.request(
        { host: '127.0.0.1', port, method: 'GET', path: '/index.html', headers: { Host: 'localhost' }, agent },
        (res) => {
          res.resume();
          res.on('end', resolve);
        }
      );
      req.on('error', reject);
      req.end();
    });
    lats.push(Number(process.hrtime.bigint() - t0) / 1e6);
  }
  agent.destroy();
  lats.sort((a, b) => a - b);
  const p50 = lats[Math.floor(lats.length * 0.5)];
  console.log(JSON.stringify({ p50_ms: p50 }));
}
main().catch((e) => { console.error(e); process.exit(1); });
"""


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def get_rss_kib(pid: int) -> int:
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


def run_bench(port: int, count: int) -> float:
    import json

    res = subprocess.run(
        ["node", "-e", NODE_BENCH, str(port), str(count)],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(res.stdout.strip())
    assert "p50_ms" in data, f"missing p50_ms in {res.stdout!r} stderr={res.stderr!r}"
    return float(data["p50_ms"])


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        docroot = tmp / "docroot"
        docroot.mkdir()
        (docroot / "index.html").write_text("ok\n")

        silly_bin = tmp / "silly-server"
        subprocess.run(
            ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-o", str(silly_bin)],
            cwd=ROOT,
            check=True,
        )

        # 1. Disabled baseline
        p_dis = pick_port()
        cfg_dis = tmp / "disabled.yaml"
        cfg_dis.write_text(
            f"listen:\n  - type: tcp\n    host: 127.0.0.1\n    port: {p_dis}\n"
            f'hosts:\n  "localhost":\n    paths:\n      "/":\n        file.dir: {docroot}\n'
        )
        proc = subprocess.Popen([str(silly_bin), "-c", str(cfg_dis)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_tcp(p_dis)
            run_bench(p_dis, 30)
            p50_dis = run_bench(p_dis, 200)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        # 2. Narrow format
        p_nar = pick_port()
        nar_log = tmp / "narrow.log"
        cfg_nar = tmp / "narrow.yaml"
        cfg_nar.write_text(
            f"listen:\n  - type: tcp\n    host: 127.0.0.1\n    port: {p_nar}\n"
            f'hosts:\n  "localhost":\n    access-log:\n      path: {nar_log}\n      format: "%m %s %b"\n'
            f'    paths:\n      "/":\n        file.dir: {docroot}\n'
        )
        proc = subprocess.Popen([str(silly_bin), "-c", str(cfg_nar)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_tcp(p_nar)
            run_bench(p_nar, 30)
            p50_nar = run_bench(p_nar, 200)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        ratio = p50_nar / max(p50_dis, 1e-6)
        print(f"narrow vs disabled p50: disabled={p50_dis:.3f}ms narrow={p50_nar:.3f}ms ratio={ratio:.3f}x (limit <= 1.05x)")
        assert ratio <= 1.05, f"narrow p50 ratio {ratio:.3f}x > 1.05x"

        # 3. Full telemetry RSS, idle CPU, and SIGTERM flush
        p_full = pick_port()
        full_log = tmp / "full.log"
        cfg_full = tmp / "full.yaml"
        cfg_full.write_text(
            f"listen:\n  - type: tcp\n    host: 127.0.0.1\n    port: {p_full}\n"
            f'hosts:\n  "localhost":\n    access-log:\n      path: {full_log}\n'
            f'      escape: json\n'
            f'      format: "{{\\"m\\":\\"%m\\",\\"s\\":%s,\\"b\\":%b,\\"cid\\":\\"%{{connection-id}}x\\",\\"t\\":\\"%{{request-total-time}}x\\"}}"\n'
            f'    paths:\n      "/":\n        file.dir: {docroot}\n'
        )
        proc = subprocess.Popen([str(silly_bin), "-c", str(cfg_full)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_tcp(p_full)
            run_bench(p_full, 30)
            rss_before = get_rss_kib(proc.pid)
            run_bench(p_full, 500)
            rss_after = get_rss_kib(proc.pid)
            rss_delta = rss_after - rss_before
            print(f"full telemetry 500x RSS: before={rss_before}KiB after={rss_after}KiB delta={rss_delta:+d}KiB (limit <= 8192KiB)")
            assert rss_delta <= 8192, f"RSS delta {rss_delta}KiB > 8192KiB"

            cpu0 = get_cpu_sec(proc.pid)
            time.sleep(2.0)
            cpu1 = get_cpu_sec(proc.pid)
            cpu_delta = cpu1 - cpu0
            print(f"idle CPU over 2s: {cpu_delta:.3f}s (limit < 0.25s)")
            assert cpu_delta < 0.25, f"idle CPU {cpu_delta:.3f}s >= 0.25s"

            t0 = time.monotonic()
            proc.terminate()
            rc = proc.wait(timeout=5)
            drain_ms = (time.monotonic() - t0) * 1000.0
            print(f"idle SIGTERM drain: {drain_ms:.1f}ms rc={rc} (limit < 200ms)")
            assert rc == 0, f"SIGTERM rc={rc}"
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"

            flushed = [ln for ln in full_log.read_text().splitlines() if ln.strip()]
            assert len(flushed) == 530, f"expected 530 flushed records, got {len(flushed)}"
            print(f"flushed records: {len(flushed)}/530")
        finally:
            if proc.poll() is None:
                proc.kill()

        print("access-log-telemetry cost.py passed")


if __name__ == "__main__":
    main()
