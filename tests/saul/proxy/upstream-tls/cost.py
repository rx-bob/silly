import http.client
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, proc, timeout=10.0):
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


def bench_fast_path(repo_dir: Path, tmp: Path):
    bench_c = tmp / "fast_bench.c"
    bench_bin = tmp / "fast_bench"
    bench_c.write_text(f"""
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define CLIENT_URL 4096
typedef void CURL;
typedef void CURLSH;
typedef int CURLSHcode;
typedef int curl_lock_data;
typedef int curl_lock_access;
enum {{
    CURLSHE_OK = 0,
    CURL_LOCK_DATA_SSL_SESSION = 3,
    CURLSHOPT_SHARE = 1,
    CURLSHOPT_LOCKFUNC = 3,
    CURLSHOPT_UNLOCKFUNC = 4,
    CURLSHOPT_USERDATA = 5,
}};
static CURLSH *curl_share_init(void) {{ return calloc(1, sizeof(int)); }}
static void curl_share_cleanup(CURLSH *sh) {{ free(sh); }}
static CURLSHcode curl_share_setopt(CURLSH *sh, int opt, ...) {{ (void)sh; (void)opt; return CURLSHE_OK; }}

#include "{repo_dir / 'packages/client/native/tls_cache_policy.h'}"
#include "{repo_dir / 'packages/client/native/tls_session_cache.inc'}"

static double now_sec(void) {{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}}

static volatile int sink = 0;

static int dispatch_fast(const struct client_tls_policy *pol, const char *url,
    struct client_tls_session_cache **cache) {{
    int is_https = (url[0] == 'h' && url[1] == 't' && url[2] == 't' && url[3] == 'p' &&
                    url[4] == 's' && url[5] == ':' && url[6] == '/' && url[7] == '/');
    if (is_https && pol->cache_mode == CLIENT_TLS_CACHE_ENABLED) {{
        return client_tls_cache_acquire(cache, 0, pol, url, 1000);
    }}
    return 0;
}}

static int dispatch_baseline(const char *url) {{
    return (url[0] == 'h' && url[4] == 's') ? 1 : 0;
}}

int main(void) {{
    struct client_tls_policy_table tbl;
    client_tls_policy_init(&tbl, CLIENT_TLS_VERIFY_PEER, NULL, CLIENT_TLS_CACHE_DISABLED, 0, 0, 0, 0);
    struct client_tls_session_cache *cache = NULL;
    const int N = 250000;
    const char *http_url = "http://127.0.0.1:8080/health";
    const char *https_url = "https://127.0.0.1:8443/health";

    double t0 = now_sec();
    for (int i = 0; i < N; ++i) {{
        sink += dispatch_baseline(http_url);
    }}
    double t1 = now_sec();

    double t2 = now_sec();
    for (int i = 0; i < N; ++i) {{
        sink += dispatch_fast(&tbl.policies[0], (i & 1) ? http_url : https_url, &cache);
    }}
    double t3 = now_sec();

    if (cache != NULL) {{
        fprintf(stderr, "FAIL: expected zero heap cache allocation on fast path\\n");
        return 1;
    }}
    double base_ms = (t1 - t0) * 1000.0;
    double fast_ms = (t3 - t2) * 1000.0;
    double ratio = (base_ms > 0.001) ? (fast_ms / base_ms) : 1.0;
    printf("fast-path 250k: baseline=%.3fms fast=%.3fms ratio=%.3fx lookups=0\\n", base_ms, fast_ms, ratio);
    client_tls_policy_destroy(&tbl);
    if (ratio > 1.05 && fast_ms > 5.0) {{
        fprintf(stderr, "FAIL: fast-path ratio %.3fx > 1.05x\\n", ratio);
        return 1;
    }}
    return 0;
}}
""")
    subprocess.run(["clang", "-O2", str(bench_c), "-o", str(bench_bin)], check=True)
    subprocess.run([str(bench_bin)], check=True)


def make_ca_and_cert(directory: Path, openssl_bin: str):
    ca_key = directory / "ca.key"
    ca_pem = directory / "ca.pem"
    srv_key = directory / "srv.key"
    srv_csr = directory / "srv.csr"
    srv_pem = directory / "srv.pem"
    ext = directory / "ext.cnf"
    subprocess.run(
        [openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "1",
         "-subj", "/CN=silly-cost-ca"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [openssl_bin, "req", "-newkey", "rsa:4096", "-nodes",
         "-keyout", str(srv_key), "-out", str(srv_csr),
         "-subj", "/CN=localhost"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    subprocess.run(
        [openssl_bin, "x509", "-req", "-in", str(srv_csr),
         "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
         "-out", str(srv_pem), "-days", "1", "-extfile", str(ext)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return ca_pem, srv_pem, srv_key


def bench_resumption(repo_dir: Path, tmp: Path):
    openssl_bin = os.environ.get("OPENSSL", "openssl")
    ca_pem, srv_pem, srv_key = make_ca_and_cert(tmp, openssl_bin)
    up_port = free_port()
    log_path = tmp / "s_server.log"
    args = [
        openssl_bin, "s_server",
        "-accept", f"127.0.0.1:{up_port}",
        "-cert", str(srv_pem),
        "-key", str(srv_key),
        "-www",
        "-state",
    ]
    if sys.platform == "darwin":
        args.append("-no_tls1_3")
    log_f = open(log_path, "w")
    up_proc = subprocess.Popen(args, stdout=log_f, stderr=subprocess.STDOUT, text=True)
    wait_port(up_port, up_proc)

    client_goose = tmp / "resumption_bench.goose"
    client_bin = tmp / "resumption_bench"
    client_goose.write_text(f"""import client from "{repo_dir / 'packages/client'}";
import quill from "{repo_dir / 'vendors/quill'}";
import silly from "{repo_dir}";
import std;
import client.request;
import client.transport;
import client.types;

fn run_batch(c: silly_client::Client, url: const u8[:], cache_on: bool) {{
    let mode = if cache_on {{
        silly_client::UpstreamTlsSessionCacheMode.Enabled
    }} else {{
        silly_client::UpstreamTlsSessionCacheMode.Disabled
    }};
    for _ in 100 {{
        let sub = silly_client::submit_request(c, url, silly_client::RequestOptions {{
            tls: silly_client::UpstreamTlsOptions {{
                session_cache: silly_client::UpstreamTlsSessionCache {{
                    mode: mode,
                    capacity: 16,
                    lifetime_seconds: 60,
                    ..
                }},
                ..
            }},
            ..
        }});
        assert(sub.ok);
        var req = sub.request;
        while true {{
            let snap = silly_client::snapshot(req);
            assert(snap.ok);
            if snap.status == silly_client::ClientStatus.Complete {{
                assert(snap.status_code == 200);
                break;
            }}
            assert(snap.status != silly_client::ClientStatus.Failed);
        }}
        assert(silly_client::release(req).ok);
    }}
}}

fn::main() {{
    let started = silly_client::start_client(silly_client::ClientOptions {{
        ca_file: "{ca_pem}",
        ..
    }});
    assert(started.ok);
    let url = "https://127.0.0.1:{up_port}/";
    let t0 = silly_transport::monotonic_ms().count;
    run_batch(started.client, url, false);
    let off_ms = silly_transport::monotonic_ms().count - t0;
    let t1 = silly_transport::monotonic_ms().count;
    run_batch(started.client, url, true);
    let on_ms = silly_transport::monotonic_ms().count - t1;
    let stats = silly_client::upstream_tls_stats(started.client);
    assert(stats.ok);
    print("OFF_MS=", off_ms, " ON_MS=", on_ms, " HITS=", stats.stats.cache_hits);
    assert(silly_client::stop_client(started.client).ok);
    var c = started.client;
    while true {{
        let f = silly_client::finish_client(c);
        if f.complete {{
            break;
        }}
    }}
}}
""")
    try:
        env = os.environ.copy()
        env["GOOSE_HOME"] = str(tmp / "goose_cache")
        subprocess.run(
            ["goose", "build", str(client_goose), "--offline", "-O2", "-o", str(client_bin)],
            check=True, env=env,
        )
        out = subprocess.run([str(client_bin)], check=True, capture_output=True, text=True).stdout
        m = re.search(r"OFF_MS=\s*(\d+)\s+ON_MS=\s*(\d+)\s+HITS=\s*(\d+)", out)
        assert m, f"unexpected bench output: {out}"
        off_ms, on_ms, client_hits = int(m.group(1)), int(m.group(2)), int(m.group(3))

        time.sleep(0.05)
        text = log_path.read_text(errors="replace")
        total = text.count("SSL_accept:SSLv3/TLS write server hello")
        new = text.count("SSL_accept:SSLv3/TLS write certificate")
        server_reused = max(0, total - new)

        speedup = off_ms / on_ms if on_ms > 0 else float(off_ms)
        print(f"https 100 fresh-TCP: off={off_ms}ms on={on_ms}ms speedup={speedup:.1f}x client_hits={client_hits} server_reused={server_reused}")
        assert client_hits >= 90 and server_reused >= 90, f"expected >= 90/100 resumed, got client={client_hits} server={server_reused}"
        assert speedup >= 5.0, f"expected >= 5x speedup, got {speedup:.2f}x"
    finally:
        up_proc.terminate()
        up_proc.wait(timeout=5)
        log_f.close()


def main():
    repo_dir = Path(__file__).resolve().parents[4]
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bench_fast_path(repo_dir, tmp)
        bench_resumption(repo_dir, tmp)


if __name__ == "__main__":
    main()
