#!/usr/bin/env python3
"""Verify zero-cost fast paths and throughput parity against baseline 301c52c."""
import collections
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "301c52c"

PROBE = """import client from "./packages/client";
import quill from "./vendors/quill";
import silly from ".";
import std;
import client.backend_pool;
import client.header_forwarding;
import client.location_rewrite;
import client.proxy;
import client.proxy_metadata;
import client.proxy_types;
import client.response;
import client.transport;
import client.types;

fn static_handler(ctx: silly::Context<i64, silly::NoStream>&, action: i64) {
    ctx.app += 1;
}

fn make_head(with_loc: bool, loc_val: const u8[:]) -> silly_client::ClientResponse {
    var head = silly_client::ClientResponse {
        ok: true,
        ready: true,
        status_code: if with_loc { 302 } else { 200 },
        bodyless: true,
        ..
    };
    var offset: i64 = 0;
    let names: const u8[:][4] = ["Content-Type", "Cache-Control", "X-Req-Id", "Server"];
    let vals: const u8[:][4] = ["text/plain", "no-store", "abc123", "up"];
    for i in 4 {
        head.fields.push(silly_client::ResponseHeaderField {
            name_start: offset,
            name_bytes: names[i].len,
            value_start: offset + names[i].len,
            value_bytes: vals[i].len,
        });
        head.bytes.append(names[i]);
        head.bytes.append(vals[i]);
        offset += names[i].len + vals[i].len;
    }
    if with_loc {
        head.fields.push(silly_client::ResponseHeaderField {
            name_start: offset,
            name_bytes: 8,
            value_start: offset + 8,
            value_bytes: loc_val.len,
        });
        head.bytes.append("Location");
        head.bytes.append(loc_val);
    }
    return head;
}

fn run_publish(mode: silly_client::LocationRewriteMode, head: silly_client::ClientResponse) {
    var meta = silly::StreamMetadata {
        ..
    };
    var sink: u8[1024] = [0; 1024];
    var writer = silly::ChunkWriter {
        bytes: sink,
        metadata: meta,
        ..
    };
    var state = silly_client::ProxyTransfer {
        head: head,
        head_ready: true,
        location_mode: mode,
        ..
    };
    if mode != silly_client::LocationRewriteMode.Disabled {
        state.location_bytes.append("httpspublic.example.com/apphttp://127.0.0.1:8080/v1");
        state.location_public_scheme_end = 5;
        state.location_public_auth_end = 23;
        state.location_mount_end = 27;
        state.location_incoming_end = 27;
        state.location_upstream_end = 51;
    }
    assert(silly_client::proxy_publish(state, writer) == silly_client::ClientError.None);
}

fn run_pool_match(port_str: const u8[:]) {
    let started = silly_client::start_client();
    assert(started.ok);
    let cl = started.client;
    let url = str("http://127.0.0.1:", port_str, "/v1");
    let members: silly_client::Backend[1] = [silly_client::Backend {
        url: url,
        weight: 1,
    }];
    let reg = silly_client::register_backend_pool(cl, "p", members, silly_client::BackendBalancer.RoundRobin);
    assert(reg.ok);
    let sub = silly_client::submit_proxy_request(cl, "/redirect", silly_client::RequestOptions {
        method: "GET",
        ..
    }, false, 0, reg.pool.id);
    assert(sub.ok);
    var snap = silly_client::snapshot(sub.request);
    while snap.ok && snap.status != silly_client::ClientStatus.Complete && snap.status != silly_client::ClientStatus.Failed {
        sleep_ms(1);
        snap = silly_client::snapshot(sub.request);
    }
    assert(snap.ok && snap.status == silly_client::ClientStatus.Complete);
    let head = silly_client::response(sub.request);
    var meta = silly::StreamMetadata {
        ..
    };
    var sink: u8[1024] = [0; 1024];
    var writer = silly::ChunkWriter {
        bytes: sink,
        metadata: meta,
        ..
    };
    var state = silly_client::ProxyTransfer {
        upstream: sub.request,
        head: head,
        head_ready: true,
        location_mode: silly_client::LocationRewriteMode.Auto,
        location_has_pool: true,
        ..
    };
    state.location_bytes.append("httpspublic.example.com/app");
    state.location_public_scheme_end = 5;
    state.location_public_auth_end = 23;
    state.location_mount_end = 27;
    state.location_incoming_end = 27;
    state.location_upstream_end = 27;
    assert(silly_client::proxy_publish(state, writer) == silly_client::ClientError.None);
    silly_client::release(sub.request);
    silly_client::stop_client(cl);
    var fin = silly_client::finish_client(cl);
    while !fin.complete {
        sleep_ms(1);
        fin = silly_client::finish_client(cl);
    }
}

fn main() {
    print("MODE:non_proxy_static");
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.get("/v1", 1);
    var plan = silly::prepare(router);
    var app: i64 = 0;
    var out_fields: silly::HeaderField[>..] = [];
    var out_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    let req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        method: "GET",
        target: "/v1",
        ..
    };
    var resp = silly::Response {
        header_fields: out_fields,
        header_bytes: out_bytes,
        output: output,
        ..
    };
    var ctx = silly::Context<i64, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
        ..
    };
    silly::dispatch_route(plan, ctx, static_handler);
    assert(app == 1);

    print("MODE:location_disabled_302");
    run_publish(silly_client::LocationRewriteMode.Disabled, make_head(true, "http://127.0.0.1:8080/v1/x"));

    print("MODE:enabled_200_no_location");
    run_publish(silly_client::LocationRewriteMode.Auto, make_head(false, ""));

    print("MODE:enabled_302_relative");
    run_publish(silly_client::LocationRewriteMode.Auto, make_head(true, "/login"));

    print("MODE:enabled_302_pool_match");
    run_pool_match("__PORT__");
}
"""

BENCH_PROBE = """import client from "./packages/client";
import quill from "./vendors/quill";
import silly from ".";
import client.proxy_metadata;
import client.proxy_types;
import client.response;
import client.types;

fn make_head() -> silly_client::ClientResponse {
    var head = silly_client::ClientResponse {
        ok: true,
        ready: true,
        status_code: 200,
        bodyless: true,
        ..
    };
    var offset: i64 = 0;
    let names: const u8[:][10] = [
        "Content-Type", "Cache-Control", "X-Req-Id", "Server", "Vary",
        "ETag", "X-Edge", "X-Frame-Options", "X-Content-Type-Options", "Pragma"
    ];
    let vals: const u8[:][10] = [
        "application/json", "no-store", "req-9912", "upstream", "Accept-Encoding",
        "W/1234", "fra-01", "DENY", "nosniff", "no-cache"
    ];
    for i in 10 {
        head.fields.push(silly_client::ResponseHeaderField {
            name_start: offset,
            name_bytes: names[i].len,
            value_start: offset + names[i].len,
            value_bytes: vals[i].len,
        });
        head.bytes.append(names[i]);
        head.bytes.append(vals[i]);
        offset += names[i].len + vals[i].len;
    }
    return head;
}

fn main() {
    let head = make_head();
    var meta = silly::StreamMetadata {
        ..
    };
    var sink: u8[1024] = [0; 1024];
    var writer = silly::ChunkWriter {
        bytes: sink,
        metadata: meta,
        ..
    };
    var state = silly_client::ProxyTransfer {
        head: head,
        head_ready: true,
        ..
    };
    var total: i64 = 0;
    for _ in 250000 {
        assert(silly_client::proxy_publish(state, writer) == silly_client::ClientError.None);
        total += meta.header_fields.len;
    }
    print(total);
}
"""


class PoolRedirectHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        port = self.server.server_address[1]
        self.send_response(302)
        self.send_header("Location", f"http://127.0.0.1:{port}/v1/next")
        self.send_header("Content-Length", "0")
        self.end_headers()


def inject(path: Path, needle: str, replacement: str) -> None:
    text = path.read_text()
    assert text.count(needle) == 1, (path, needle)
    path.write_text(text.replace(needle, replacement))


def instrument(root: Path) -> None:
    lr = root / "packages/client/location_rewrite.goose"
    inject(
        lr,
        "fn rewrite_location_into(out: u8[>..]&, location: const u8[:], target: LocationRewriteTarget) -> bool {\n",
        'fn rewrite_location_into(out: u8[>..]&, location: const u8[:], target: LocationRewriteTarget) -> bool {\n'
        '    print("LR:parse");\n',
    )
    inject(
        lr,
        "    out.append(loc.suffix);\n    return true;",
        '    out.append(loc.suffix);\n    print("LR:rewrite");\n    return true;',
    )
    cfile = root / "packages/client/native/client.c"
    inject(
        cfile,
        "int64_t silly_client_upstream_base(int64_t epoch, int64_t token, client_bytes output) {\n",
        'int64_t silly_client_upstream_base(int64_t epoch, int64_t token, client_bytes output) {\n'
        '    printf("LR:pool_base\\n"); fflush(stdout);\n',
    )


def check_instrumentation(work: Path) -> None:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), PoolRedirectHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cand = work / "inst"
        shutil.copytree(ROOT, cand, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        instrument(cand)
        (cand / "cost_probe.goose").write_text(PROBE.replace("__PORT__", str(port)))
        binary = work / "cost_probe"
        subprocess.run(["goose", "build", "cost_probe.goose", "--offline", "-o", str(binary)], cwd=cand, check=True)
        out = subprocess.check_output([str(binary)], text=True)
        counts: dict[str, collections.Counter] = {}
        current = ""
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("MODE:"):
                current = s[5:]
                counts[current] = collections.Counter()
            elif s.startswith("LR:") and current:
                counts[current][s] += 1

        for mode_name in ("non_proxy_static", "location_disabled_302", "enabled_200_no_location"):
            c = counts[mode_name]
            assert c["LR:rewrite"] == 0 and c["LR:parse"] == 0 and c["LR:pool_base"] == 0, (mode_name, c)

        c_rel = counts["enabled_302_relative"]
        assert c_rel["LR:rewrite"] == 0 and c_rel["LR:parse"] == 1 and c_rel["LR:pool_base"] <= 1, c_rel

        c_pool = counts["enabled_302_pool_match"]
        assert c_pool["LR:rewrite"] == 1 and c_pool["LR:parse"] == 1 and c_pool["LR:pool_base"] == 1, c_pool
        print(
            "instrumentation checks passed: static=(0,0,0) disabled=(0,0,0) "
            "no_loc=(0,0,0) relative=(0,1,<=1) pool_match=(1,1,1)"
        )
    finally:
        srv.shutdown()


def build_bench_binary(source: Path, binary: Path) -> None:
    (source / "bench_probe.goose").write_text(BENCH_PROBE)
    subprocess.run(["goose", "build", "bench_probe.goose", "--offline", "-o", str(binary)], cwd=source, check=True)


def check_throughput(work: Path) -> None:
    base = work / "base"
    base.mkdir()
    archive = work / "base.tar"
    with archive.open("wb") as stream:
        subprocess.run(["git", "archive", BASE_COMMIT], cwd=ROOT, stdout=stream, check=True)
    subprocess.run(["tar", "-xf", str(archive), "-C", str(base)], check=True)
    shutil.copytree(ROOT / "vendors/quill", base / "vendors/quill",
                    dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
    cand = work / "cand"
    shutil.copytree(ROOT, cand, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    base_bin = work / "bench_base"
    cand_bin = work / "bench_cand"
    build_bench_binary(base, base_bin)
    build_bench_binary(cand, cand_bin)
    subprocess.run([str(base_bin)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([str(cand_bin)], check=True, stdout=subprocess.DEVNULL)
    t_base = float("inf")
    t_cand = float("inf")
    for _ in range(7):
        t0 = time.perf_counter()
        subprocess.run([str(base_bin)], check=True, stdout=subprocess.DEVNULL)
        t_base = min(t_base, time.perf_counter() - t0)
        t0 = time.perf_counter()
        subprocess.run([str(cand_bin)], check=True, stdout=subprocess.DEVNULL)
        t_cand = min(t_cand, time.perf_counter() - t0)
    delta_pct = ((t_cand - t_base) / t_base) * 100.0
    print(f"fast-path benchmark (250k calls): base={t_base*1000:.2f}ms cand={t_cand*1000:.2f}ms delta={delta_pct:+.2f}%")
    assert delta_pct <= 5.0, f"fast-path regression {delta_pct:.2f}% > 5.0%"


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="silly-lr-cost-", dir=Path.home()) as d:
        work = Path(d)
        check_instrumentation(work)
        check_throughput(work)


if __name__ == "__main__":
    main()
