#!/usr/bin/env python3
import base64
import hashlib
import http.client
import os
import signal
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]


def check_static_zero_alloc():
    for rel in [
        "src/policy/basic_auth/crypto_md5.goose",
        "src/policy/basic_auth/crypto_sha1.goose",
        "src/policy/basic_auth/ht_path.goose",
        "src/policy/basic_auth/basic_auth_eval.goose",
    ]:
        text = (ROOT / rel).read_text()
        assert "[>..]" not in text, f"dynamic list found in {rel}"
        assert "str(" not in text, f"str() call found in {rel}"
    codec_text = (ROOT / "src/policy/basic_auth/basic_auth_codec.goose").read_text()
    assert "= [>..]" not in codec_text, "dynamic list alloc found in basic_auth_codec.goose"
    assert "str(" not in codec_text, "str() call found in basic_auth_codec.goose"
    print("Static zero-alloc scan OK: 0 [>..] and 0 str()")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on {port}")


def rss_kib(pid):
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, check=True)
    return int(out.stdout.strip())


def cpu_seconds(pid):
    out = subprocess.run(["ps", "-o", "cputime=", "-p", str(pid)], capture_output=True, text=True, check=True)
    raw = out.stdout.strip()
    parts = raw.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60.0 + float(parts[1])
    return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])


def sha1_htpasswd_hash(password):
    digest = hashlib.sha1(password.encode("utf-8")).digest()
    return "{SHA}" + base64.b64encode(digest).decode("ascii")


def apr1_htpasswd_hash(password):
    openssl = os.environ.get("OPENSSL", "openssl")
    res = subprocess.run(
        [openssl, "passwd", "-apr1", password],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def basic_header(user, password):
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def bench_path(port, path, headers=None, n=120):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = headers or {}
    for _ in range(20):
        conn.request("GET", path, headers=hdrs)
        conn.getresponse().read()
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        resp.read()
        times.append(time.perf_counter() - t0)
        assert resp.status == 200, f"expected 200 on {path}, got {resp.status}"
    conn.close()
    return statistics.median(times)


def main():
    check_static_zero_alloc()
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        bin_path = td / "silly-server"
        env = os.environ.copy()
        env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
        env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
        subprocess.run(
            ["goose", "build", "-O2", "-o", str(bin_path), "cmd/silly-server/main.goose", "--offline"],
            cwd=ROOT,
            env=env,
            check=True,
        )
        pub = td / "public"
        pub.mkdir()
        (pub / "item.txt").write_text("hello basic_auth benchmark\n")
        (pub / ".htpasswd").write_text("secret\n")

        htpasswd = td / "htpasswd"
        htpasswd.write_text(
            f"shauser:{sha1_htpasswd_hash('shapass')}\n"
            f"apruser:{apr1_htpasswd_hash('aprpass')}\n"
        )

        port = free_port()
        cfg = td / "silly.yaml"
        cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {port}
hosts:
  "127.0.0.1:{port}":
    paths:
      /off:
        file.dir: {pub}
      /on:
        basic-auth:
          realm: BenchRealm
          file: {htpasswd}
        file.dir: {pub}
"""
        )
        proc = subprocess.Popen([str(bin_path), "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(port)
            sha_hdrs = {"Authorization": basic_header("shauser", "shapass")}
            apr_hdrs = {"Authorization": basic_header("apruser", "aprpass")}
            off_samples = []
            on_samples = []
            for _ in range(5):
                off_samples.append(bench_path(port, "/off/item.txt"))
                on_samples.append(bench_path(port, "/on/item.txt", headers=sha_hdrs))
            p50_off = statistics.median(off_samples)
            p50_on = statistics.median(on_samples)
            ratio = p50_on / p50_off if p50_off > 0 else 1.0
            print(f"Keep-alive p50: off={p50_off*1e6:.1f}us sha_on={p50_on*1e6:.1f}us ratio={ratio:.3f}x")
            assert ratio <= 1.05, f"p50 ratio {ratio:.3f}x > 1.05x"

            rss_before = rss_kib(proc.pid)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            for i in range(500):
                mod = i % 4
                if mod == 0:
                    conn.request("GET", "/on/item.txt", headers=sha_hdrs)
                elif mod == 1:
                    conn.request("GET", "/on/item.txt", headers=apr_hdrs)
                elif mod == 2:
                    conn.request("GET", "/on/item.txt")
                else:
                    conn.request("GET", "/on/.htpasswd", headers=sha_hdrs)
                conn.getresponse().read()
            conn.close()
            rss_after = rss_kib(proc.pid)
            rss_delta = rss_after - rss_before
            print(f"RSS delta over 500 mixed requests: {rss_delta} KiB")
            assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB > 4096 KiB"

            cpu_before = cpu_seconds(proc.pid)
            time.sleep(2.0)
            cpu_after = cpu_seconds(proc.pid)
            idle_cpu = cpu_after - cpu_before
            print(f"Idle 2.0s CPU: {idle_cpu:.3f}s")
            assert idle_cpu < 0.25, f"idle CPU {idle_cpu:.3f}s >= 0.25s"

            t0 = time.perf_counter()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"SIGTERM drain: rc={rc} in {drain_ms:.1f}ms")
            assert rc == 0, f"SIGTERM rc={rc}"
            assert drain_ms < 200.0, f"drain {drain_ms:.1f}ms >= 200ms"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    print("basic_auth cost gate passed")


if __name__ == "__main__":
    main()
