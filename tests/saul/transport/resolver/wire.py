#!/usr/bin/env python3
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/standalone"))
from fixture_support.directives import expected_directives  # noqa: E402


def build_env(goose_home):
    env = os.environ.copy()
    env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    env.setdefault("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
    env.setdefault("PYTHON_TLS13", "/opt/homebrew/bin/python3")
    env["GOOSE_HOME"] = str(goose_home)
    return env


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        goose_home = td_path / "goose"
        goose_home.mkdir()
        env = build_env(goose_home)

        server_bin = td_path / "silly-server"
        subprocess.run(
            ["goose", "build", "cmd/silly-server/main.goose", "-O2", "--offline", "-o", str(server_bin)],
            cwd=ROOT,
            env=env,
            check=True,
        )

        out = subprocess.run(
            [str(server_bin), "--list-directives"],
            cwd=ROOT,
            env=env,
            text=True,
            capture_output=True,
            check=True,
        ).stdout.splitlines()
        exp = expected_directives()
        assert out == exp, f"directives mismatch: got {len(out)} expected {len(exp)}"
        assert "num-name-resolution-threads" in out
        print(f"directives OK ({len(out)} sorted)")

        web_root = td_path / "www"
        web_root.mkdir()
        (web_root / "index.html").write_text("hello resolver\n")

        def run_test_mode(yaml_text):
            cfg = td_path / "cfg.yaml"
            cfg.write_text(yaml_text)
            return subprocess.run(
                [str(server_bin), "-m", "test", "-c", str(cfg)],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
            )

        base = (
            f"hosts:\n  \"127.0.0.1:18080\":\n    listen:\n      port: 18080\n"
            f"    paths:\n      \"/\":\n        file.dir: {web_root}\n"
        )
        for ok_prefix in ("", "num-name-resolution-threads: 1\n",
                          "num-name-resolution-threads: 32\n", "num-name-resolution-threads: 64\n"):
            res = run_test_mode(ok_prefix + base)
            assert res.returncode == 0, f"expected -m test ok for {ok_prefix!r}: {res.stderr}"
        for bad_prefix in ("num-name-resolution-threads: 0\n", "num-name-resolution-threads: -1\n",
                           "num-name-resolution-threads: 65\n", "num-name-resolution-threads: abc\n",
                           "num-name-resolution-threads: [8]\n"):
            res = run_test_mode(bad_prefix + base)
            assert res.returncode != 0, f"expected -m test fail for {bad_prefix!r}"
        bad_scope = (
            f"hosts:\n  \"127.0.0.1:18080\":\n    num-name-resolution-threads: 8\n"
            f"    listen:\n      port: 18080\n    paths:\n      \"/\":\n        file.dir: {web_root}\n"
        )
        assert run_test_mode(bad_scope).returncode != 0
        print("-m test matrix OK")

        port = free_port()
        live_cfg = td_path / "live.yaml"
        live_cfg.write_text(
            f"num-name-resolution-threads: 8\nhosts:\n  \"127.0.0.1:{port}\":\n"
            f"    listen:\n      host: 127.0.0.1\n      port: {port}\n"
            f"    paths:\n      \"/\":\n        file.dir: {web_root}\n"
        )
        proc = subprocess.Popen(
            [str(server_bin), "-c", str(live_cfg)],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 5.0
            body = b""
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5) as s:
                        s.sendall(b"GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                        while True:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            body += chunk
                        break
                except OSError:
                    time.sleep(0.05)
            assert b"200 OK" in body and b"hello resolver" in body, f"unexpected HTTP response: {body!r}"
            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5.0)
            drain_ms = (time.monotonic() - t0) * 1000.0
            assert rc == 0, f"server exit rc={rc}"
            assert drain_ms < 200.0, f"server SIGTERM drain took {drain_ms:.1f}ms (>= 200ms)"
            print(f"live server HTTP + SIGTERM drain OK ({drain_ms:.1f}ms)")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        conc_bin = td_path / "resolver_concurrency_test"
        subprocess.run(
            ["goose", "build", "tests/transport/resolver/resolver_concurrency_test.goose",
             "--offline", "-o", str(conc_bin)],
            cwd=ROOT,
            env=env,
            check=True,
        )
        subprocess.run([str(conc_bin)], cwd=ROOT, env=env, check=True)
        print("resolver_concurrency_test OK")

        desc_bin = td_path / "descriptor_budget_test"
        subprocess.run(
            ["goose", "build", "tests/standalone/descriptor/descriptor_budget_test.goose",
             "--offline", "-o", str(desc_bin)],
            cwd=ROOT,
            env=env,
            check=True,
        )
        subprocess.run([str(desc_bin)], cwd=ROOT, env=env, check=True)
        print("descriptor_budget_test OK")

        priv_dir = td_path / "priv"
        priv_dir.mkdir()
        subprocess.run(
            [sys.executable, "tests/standalone/privilege/process_privileges.py",
             str(server_bin), str(priv_dir)],
            cwd=ROOT,
            env=env,
            check=True,
        )
        print("process_privileges.py OK")
        print("resolver wire.py passed")


if __name__ == "__main__":
    main()
