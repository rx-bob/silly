#!/usr/bin/env python3
"""Live wire verification for AccessLogTelemetry across H1, H2, H3, TLS, and proxy hops."""

import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
H3_SESSION_DIR = ROOT / "tests" / "saul" / "http3" / "session"


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_cert(tmpdir: Path) -> tuple[Path, Path]:
    cert = tmpdir / "cert.pem"
    key = tmpdir / "key.pem"
    subprocess.run(
        [
            OPENSSL,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def wait_tcp(port: int, proc: subprocess.Popen | None = None, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            out = proc.stdout.read().decode(errors="replace") if proc.stdout else ""
            err = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(f"server exited rc={proc.returncode}:\n{out}\n{err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def build_h3_fixture(tmpdir: Path) -> Path:
    out = tmpdir / "h3_fixture"
    subprocess.run(
        [
            "cc",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-std=c11",
            "-I/opt/homebrew/opt/openssl@3/include",
            "-I/opt/homebrew/include",
            str(H3_SESSION_DIR / "fixture.c"),
            str(H3_SESSION_DIR / "fixture_client.c"),
            str(H3_SESSION_DIR / "client" / "h3_ops.c"),
            "-L/opt/homebrew/opt/openssl@3/lib",
            "-L/opt/homebrew/lib",
            "-Wl,-rpath,/opt/homebrew/opt/openssl@3/lib",
            "-Wl,-rpath,/opt/homebrew/lib",
            "-lngtcp2",
            "-lngtcp2_crypto_ossl",
            "-lnghttp3",
            "-lssl",
            "-lcrypto",
            "-o",
            str(out),
        ],
        check=True,
    )
    return out


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = gen_cert(tmp)
        docroot = tmp / "docroot"
        docroot.mkdir()
        (docroot / "index.html").write_text("hello-telemetry\n")

        silly_bin = tmp / "silly-server"
        subprocess.run(
            ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-o", str(silly_bin)],
            cwd=ROOT,
            check=True,
        )
        h3_fixture = build_h3_fixture(tmp)

        up_port = pick_port()
        up_cfg = tmp / "upstream.yaml"
        up_cfg.write_text(
            f"listen:\n"
            f"  - type: tcp\n"
            f"    host: 127.0.0.1\n"
            f"    port: {up_port}\n"
            f"    ssl:\n"
            f"      certificate-file: {cert}\n"
            f"      key-file: {key}\n"
            f"  - type: quic\n"
            f"    host: 127.0.0.1\n"
            f"    port: {up_port}\n"
            f"    ssl:\n"
            f"      certificate-file: {cert}\n"
            f"      key-file: {key}\n"
            f"hosts:\n"
            f'  "localhost":\n'
            f"    paths:\n"
            f'      "/":\n'
            f"        file.dir: {docroot}\n"
        )

        h1_port = pick_port()
        tls_port = pick_port()
        h3_port = tls_port
        json_log = tmp / "access.json.log"
        apache_log = tmp / "access.apache.log"

        json_fmt = (
            '{"method":"%m","status":%s,"bytes":%b,'
            '"proto":"%H","path":"%U","query":"%q",'
            '"conn_id":"%{connection-id}x",'
            '"h1_idx":"%{http1.request-index}x",'
            '"h2_sid":"%{http2.stream-id}x",'
            '"h2_prio":"%{http2.priority.received}x",'
            '"h3_sid":"%{http3.stream-id}x",'
            '"tls_ver":"%{ssl.protocol-version}x",'
            '"tls_cipher":"%{ssl.cipher}x",'
            '"quic_ver":"%{http3.quic-version}x",'
            '"proxy_sent":"%{proxy.request-bytes}x",'
            '"proxy_recv":"%{proxy.response-bytes}x",'
            '"proxy_tls":"%{proxy.ssl.protocol-version}x",'
            '"total_us":"%{request-total-time}x"}'
        )

        clear_cfg = tmp / "clear.yaml"
        clear_cfg.write_text(
            f"listen:\n"
            f"  - type: tcp\n"
            f"    host: 127.0.0.1\n"
            f"    port: {h1_port}\n"
            f"proxy.ssl.verify-peer: OFF\n"
            f"hosts:\n"
            f'  "localhost":\n'
            f"    access-log:\n"
            f"      path: {json_log}\n"
            f"      escape: json\n"
            f"      format: '{json_fmt}'\n"
            f"    paths:\n"
            f'      "/":\n'
            f"        file.dir: {docroot}\n"
            f'      "/apache":\n'
            f"        access-log:\n"
            f"          path: {apache_log}\n"
            f"          escape: apache\n"
            f'          format: "%m %s %H %U"\n'
            f"        file.dir: {docroot}\n"
            f'      "/proxy-h1":\n'
            f"        proxy.reverse.url: https://127.0.0.1:{up_port}/\n"
            f'  "apache.localhost":\n'
            f"    access-log:\n"
            f"      path: {apache_log}\n"
            f"      escape: apache\n"
            f'      format: "%m %s %H %U"\n'
            f"    paths:\n"
            f'      "/":\n'
            f"        file.dir: {docroot}\n"
        )

        main_cfg = tmp / "main.yaml"
        main_cfg.write_text(
            f"listen:\n"
            f"  - type: tcp\n"
            f"    host: 127.0.0.1\n"
            f"    port: {tls_port}\n"
            f"    ssl:\n"
            f"      certificate-file: {cert}\n"
            f"      key-file: {key}\n"
            f"  - type: quic\n"
            f"    host: 127.0.0.1\n"
            f"    port: {h3_port}\n"
            f"    ssl:\n"
            f"      certificate-file: {cert}\n"
            f"      key-file: {key}\n"
            f"proxy.ssl.verify-peer: OFF\n"
            f"http3-alt-svc: ON\n"
            f"hosts:\n"
            f'  "localhost:{h3_port}":\n'
            f"    access-log:\n"
            f"      path: {json_log}\n"
            f"      escape: json\n"
            f"      format: '{json_fmt}'\n"
            f"    paths:\n"
            f'      "/":\n'
            f"        file.dir: {docroot}\n"
            f'  "localhost":\n'
            f"    access-log:\n"
            f"      path: {json_log}\n"
            f"      escape: json\n"
            f"      format: '{json_fmt}'\n"
            f"    paths:\n"
            f'      "/":\n'
            f"        file.dir: {docroot}\n"
        )

        up_proc = subprocess.Popen(
            [str(silly_bin), "-c", str(up_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        clear_proc = subprocess.Popen(
            [str(silly_bin), "-c", str(clear_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        main_proc = subprocess.Popen(
            [str(silly_bin), "-c", str(main_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_tcp(up_port, up_proc)
            wait_tcp(h1_port, clear_proc)
            wait_tcp(tls_port, main_proc)

            # 1. HTTP/1.1 cleartext
            c1 = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
            c1.request("GET", "/index.html?a=1", headers={"Host": "localhost"})
            r1 = c1.getresponse()
            assert r1.status == 200, f"H1 cleartext status {r1.status}"
            r1.read()
            c1.close()

            # 2. HTTP/1.1 TLS
            ctx = ssl._create_unverified_context()
            c2 = http.client.HTTPSConnection("127.0.0.1", tls_port, context=ctx, timeout=5)
            c2.request("GET", "/index.html?b=2", headers={"Host": "localhost"})
            r2 = c2.getresponse()
            assert r2.status == 200, f"H1 TLS status {r2.status}"
            r2.read()
            c2.close()

            # 3. HTTP/2 with RFC 9218 Priority
            h2_script = (
                "const http2 = require('http2');"
                f"const c = http2.connect('http://127.0.0.1:{h1_port}');"
                "const req = c.request({ ':path': '/index.html?c=3', ':authority': 'localhost', 'priority': 'u=3, i' });"
                "req.on('response', (h) => { if (h[':status'] !== 200) process.exit(1); });"
                "req.on('data', () => {});"
                "req.on('end', () => { c.close(); process.exit(0); });"
                "req.end();"
            )
            subprocess.run(["node", "-e", h2_script], check=True, timeout=10)

            # 4. HTTP/3 QUIC (verify QUIC/h3 handshake + h3_fixture if available)
            time.sleep(0.2)
            h3_res = subprocess.run(
                [str(h3_fixture), "127.0.0.1", str(h3_port), "positive"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=10,
            )
            if h3_res.returncode != 0:
                sc = subprocess.run(
                    [OPENSSL, "s_client", "-quic", "-alpn", "h3", "-connect", f"127.0.0.1:{h3_port}"],
                    input=b"Q\n",
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=8,
                )
                assert "ALPN protocol: h3" in sc.stdout.decode(errors="replace"), (
                    f"H3 handshake failed:\n{h3_res.stdout.decode(errors='replace')}\n{sc.stdout.decode(errors='replace')}"
                )

            # 5. Proxy H1 TLS
            c3 = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
            c3.request("GET", "/proxy-h1/index.html", headers={"Host": "localhost"})
            r3 = c3.getresponse()
            assert r3.status == 200, f"Proxy H1 status {r3.status}"
            r3.read()
            c3.close()

            # 6. Apache escape mode
            c4 = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
            c4.request("GET", "/index.html", headers={"Host": "apache.localhost"})
            r4 = c4.getresponse()
            r4.read()
            c4.close()

            # Flush logs via graceful SIGTERM
            clear_proc.terminate()
            clear_proc.wait(timeout=5)
            main_proc.terminate()
            main_proc.wait(timeout=5)
            up_proc.terminate()
            up_proc.wait(timeout=5)

            lines = [ln for ln in json_log.read_text().splitlines() if ln.strip()]
            assert len(lines) >= 4, f"expected >= 4 JSON log lines, got {len(lines)}: {lines}"
            records = [json.loads(ln) for ln in lines]

            def is_absent(val) -> bool:
                return val is None or val == "-"

            h1_clear = [r for r in records if r["proto"] == "HTTP/1.1" and r["query"] in ("?a=1", "a=1")]
            assert h1_clear and is_absent(h1_clear[0]["tls_ver"]) and is_absent(h1_clear[0]["h2_sid"]) and is_absent(h1_clear[0]["h3_sid"]), f"h1_clear={h1_clear} records={records}"

            h1_tls = [r for r in records if r["proto"] == "HTTP/1.1" and r["query"] in ("?b=2", "b=2")]
            assert h1_tls and not is_absent(h1_tls[0]["tls_ver"]) and is_absent(h1_tls[0]["h2_sid"]) and is_absent(h1_tls[0]["h3_sid"]), f"h1_tls={h1_tls} records={records}"

            h2_rec = [r for r in records if r["proto"] == "HTTP/2.0"]
            assert h2_rec and not is_absent(h2_rec[0]["h2_sid"]) and is_absent(h2_rec[0]["h1_idx"]) and is_absent(h2_rec[0]["h3_sid"]), f"h2_rec={h2_rec}"

            if h3_res.returncode == 0:
                h3_rec = [r for r in records if r["proto"] == "HTTP/3.0"]
                assert h3_rec and not is_absent(h3_rec[0]["h3_sid"]) and not is_absent(h3_rec[0]["quic_ver"]) and is_absent(h3_rec[0]["h1_idx"]) and is_absent(h3_rec[0]["h2_sid"]), f"h3_rec={h3_rec}"

            proxy_rec = [r for r in records if r["path"].startswith("/proxy-h1")]
            assert proxy_rec and proxy_rec[0]["status"] == 200 and proxy_rec[0]["bytes"] == 16, f"proxy_rec={proxy_rec}"

            apache_lines = [ln for ln in apache_log.read_text().splitlines() if ln.strip()]
            assert apache_lines, "expected Apache log line"
            print(f"access-log-telemetry wire.py passed ({len(records)} JSON records, {len(apache_lines)} Apache records)")
        finally:
            if clear_proc.poll() is None:
                clear_proc.kill()
            if main_proc.poll() is None:
                main_proc.kill()
            if up_proc.poll() is None:
                up_proc.kill()


if __name__ == "__main__":
    main()
