#!/usr/bin/env python3
"""Cost, zero-alloc, keep-alive p50, RSS, idle CPU, and SIGTERM drain gates for forward CONNECT."""

import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]

NODE_BENCH_SCRIPT = r"""
const http = require('http');

const [, basePortStr, candPortStr, countStr] = process.argv;
const basePort = parseInt(basePortStr, 10);
const candPort = parseInt(candPortStr, 10);
const count = parseInt(countStr, 10);

function p50(lats) {
  const s = [...lats].sort((a, b) => a - b);
  return s[Math.floor(s.length * 0.50)] / 1e6;
}

async function runH1(port, n) {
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
          method: 'GET',
          path: '/get',
          headers: { Host: 'bench.test' },
          agent,
        }, (res) => {
          res.resume();
          res.on('end', () => {
            if (res.statusCode !== 200) reject(new Error(`H1 ${res.statusCode}`));
            else resolve();
          });
        });
        req.on('error', reject);
        req.end();
      });
      lats.push(Number(process.hrtime.bigint() - t0));
    }
  }));
  agent.destroy();
  return p50(lats);
}

(async () => {
  await runH1(basePort, 40);
  await runH1(candPort, 40);
  const ratios = [];
  let baseSum = 0;
  let candSum = 0;
  for (let r = 0; r < 5; r++) {
    const b = await runH1(basePort, count);
    const c = await runH1(candPort, count);
    baseSum += b;
    candSum += c;
    ratios.push(c / b);
  }
  ratios.sort((a, b) => a - b);
  console.log(JSON.stringify({
    base_p50_ms: baseSum / 5,
    cand_p50_ms: candSum / 5,
    median_ratio: ratios[Math.floor(ratios.length / 2)],
  }));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""


def build_env(goose_home: Path) -> dict:
    env = os.environ.copy()
    cpaths = [env.get("CPATH", "")]
    lpaths = [env.get("LIBRARY_PATH", "")]
    for d in ("/opt/homebrew/opt/openssl@3/include", "/opt/homebrew/opt/libngtcp2/include", "/opt/homebrew/include"):
        if os.path.isdir(d) and d not in cpaths[0]:
            cpaths.append(d)
    for d in ("/opt/homebrew/opt/openssl@3/lib", "/opt/homebrew/opt/libngtcp2/lib", "/opt/homebrew/lib"):
        if os.path.isdir(d) and d not in lpaths[0]:
            lpaths.append(d)
    env["CPATH"] = ":".join(p for p in cpaths if p)
    env["LIBRARY_PATH"] = ":".join(p for p in lpaths if p)
    env["GOOSE_HOME"] = str(goose_home)
    return env


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"server exited early ({proc.returncode}): {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def get_rss_kb(pid: int) -> int:
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out)


def get_cpu_seconds(pid: int) -> float:
    out = subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True).strip()
    # Format on macOS/Linux: MM:SS.cc or HH:MM:SS
    parts = out.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60 + float(parts[1])
    if len(parts) == 3:
        return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
    return float(out)


def check_static_zero_alloc() -> None:
    connect_dir = ROOT / "src/tunnel/connect"
    files = sorted(connect_dir.glob("*.goose"))
    assert len(files) > 0, "no .goose files found in src/tunnel/connect"
    for p in files:
        text = p.read_text()
        assert "[>..]" not in text, f"{p} contains [>..]"
        assert not re.search(r"\bstr\s*\(", text), f"{p} contains str("
    print(f"Static zero-alloc scan OK ({len(files)} files, 0 [>..], 0 str())")


def start_echo_server(stop_event: threading.Event) -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    def handle(conn: socket.socket) -> None:
        try:
            while not stop_event.is_set():
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    def loop() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
                threading.Thread(target=handle, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break
        srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def start_http_upstream(stop_event: threading.Event) -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"

    def handle(conn: socket.socket) -> None:
        try:
            while not stop_event.is_set():
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(resp)
        except OSError:
            pass
        finally:
            conn.close()

    def loop() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
                threading.Thread(target=handle, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break
        srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def write_conf(path: Path, listen_port: int, upstream_port: int, enable_connect: bool) -> None:
    connect_block = ""
    if enable_connect:
        connect_block = """      "/":
        proxy.connect: ["+127.0.0.1/32", "+192.0.2.1/32"]
"""
    path.write_text(
        f"""hosts:
  "bench.test":
    listen:
      port: {listen_port}
      host: 127.0.0.1
    paths:
{connect_block}      "/get":
        proxy.reverse.url: "http://127.0.0.1:{upstream_port}"
"""
    )


def main() -> None:
    check_static_zero_alloc()

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        goose_home = td_path / "goose"
        goose_home.mkdir()
        env = build_env(goose_home)

        if len(sys.argv) > 1:
            server_bin = Path(sys.argv[1])
        else:
            server_bin = td_path / "silly-server"
            subprocess.run(
                ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-O2", "-o", str(server_bin)],
                cwd=ROOT,
                env=env,
                check=True,
            )

        stop_event = threading.Event()
        upstream_port = start_http_upstream(stop_event)
        echo_port = start_echo_server(stop_event)

        base_port = free_port()
        cand_port = free_port()
        base_conf = td_path / "base.conf"
        cand_conf = td_path / "cand.conf"
        write_conf(base_conf, base_port, upstream_port, enable_connect=False)
        write_conf(cand_conf, cand_port, upstream_port, enable_connect=True)

        base_log = (td_path / "base.log").open("w+")
        cand_log = (td_path / "cand.log").open("w+")
        base_proc = subprocess.Popen(
            [str(server_bin), "-c", str(base_conf)],
            cwd=ROOT,
            env=env,
            stdout=base_log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        cand_proc = subprocess.Popen(
            [str(server_bin), "-c", str(cand_conf)],
            cwd=ROOT,
            env=env,
            stdout=cand_log,
            stderr=subprocess.STDOUT,
            text=True,
        )

        try:
            wait_port(base_port, base_proc)
            wait_port(cand_port, cand_proc)

            for port in (base_port, cand_port):
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                    s.sendall(b"GET /get HTTP/1.1\r\nHost: bench.test\r\n\r\n")
                    resp = s.recv(4096)
                    assert b"200" in resp, f"warmup GET /get failed on {port}: {resp!r}"

            # 1. RSS delta gate (idle)
            rss_base = get_rss_kb(base_proc.pid)
            rss_cand = get_rss_kb(cand_proc.pid)
            rss_delta = rss_cand - rss_base
            assert rss_delta >= 0, f"unexpected negative RSS delta {rss_delta}"
            assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB > 4096 KiB"

            # 2. Keep-alive p50 gate
            bench_out = subprocess.check_output(
                ["node", "-e", NODE_BENCH_SCRIPT, str(base_port), str(cand_port), "100"],
                text=True,
            )
            bench = json.loads(bench_out)
            assert bench["median_ratio"] <= 1.05, (
                f"keep-alive p50 ratio {bench['median_ratio']:.3f}x > 1.05x "
                f"(base={bench['base_p50_ms']:.3f}ms, cand={bench['cand_p50_ms']:.3f}ms)"
            )

            # 3. 2s idle CPU gate (idle + parked CONNECT dial in flight)
            # Open an active CONNECT tunnel and a parked CONNECT dial to 192.0.2.1:81
            active_sock = socket.create_connection(("127.0.0.1", cand_port), timeout=5.0)
            active_sock.sendall(
                f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode()
            )
            resp = active_sock.recv(4096)
            assert b"200" in resp, f"unexpected CONNECT response: {resp!r}"

            parked_sock = socket.create_connection(("127.0.0.1", cand_port), timeout=5.0)
            parked_sock.sendall(
                b"CONNECT 192.0.2.1:81 HTTP/1.1\r\nHost: 192.0.2.1:81\r\n\r\n"
            )

            cpu0 = get_cpu_seconds(cand_proc.pid)
            time.sleep(2.0)
            cpu1 = get_cpu_seconds(cand_proc.pid)
            cpu_delta = cpu1 - cpu0
            assert cpu_delta < 0.25, f"2s idle+parked CPU {cpu_delta:.3f}s >= 0.25s"

            # 4. SIGTERM graceful shutdown drain gate (< 200ms) with active tunnel + parked dial open
            t0 = time.monotonic()
            cand_proc.terminate()
            cand_proc.wait(timeout=5.0)
            drain_ms = (time.monotonic() - t0) * 1000.0
            active_sock.close()
            parked_sock.close()
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"

            print(
                f"cost.py OK: p50_ratio={bench['median_ratio']:.3f}x "
                f"(base={bench['base_p50_ms']:.3f}ms, cand={bench['cand_p50_ms']:.3f}ms), "
                f"rss_delta={rss_delta}KiB, cpu_2s={cpu_delta:.3f}s, drain={drain_ms:.1f}ms"
            )
        finally:
            stop_event.set()
            for p in (base_proc, cand_proc):
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        p.kill()
            base_log.close()
            cand_log.close()


if __name__ == "__main__":
    main()
