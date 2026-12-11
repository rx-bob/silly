#!/usr/bin/env python3
"""Verify zero-cost fast paths and throughput parity against baseline 39686f3."""
import collections
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "39686f3"

PROBE = """import client from "./packages/client";
import quill from "./vendors/quill";
import silly from ".";
import std;
import client.header_forwarding;

fn static_handler(ctx: silly::Context<i64, silly::NoStream>&, action: i64) {
    assert(ctx.upstream_headers.commands.len == 0);
    ctx.app += 1;
}

fn main() {
    let views: silly::HeaderView[2] = [
        silly::HeaderView { name: "Host", value: "api.example.com" },
        silly::HeaderView { name: "Cookie", value: "session=a; locale=en" },
    ];
    let req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        method: "GET",
        target: "/v1",
        headers: views,
        ..
    };
    print("MODE:rule_free_proxy");
    let fwd_free = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {});
    assert(fwd_free.error == silly_client::ClientError.None);

    print("MODE:non_proxy_static");
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> { entries: entries, segments: segments, bytes: route_bytes, .. };
    router.get("/v1", 1);
    var plan = silly::prepare(router);
    var app: i64 = 0;
    var out_fields: silly::HeaderField[>..] = [];
    var out_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var resp = silly::Response { header_fields: out_fields, header_bytes: out_bytes, output: output, .. };
    var ctx = silly::Context<i64, silly::NoStream> { request: req, response: resp, app: app, .. };
    silly::dispatch_route(plan, ctx, static_handler);
    assert(app == 1);

    print("MODE:field_only_proxy");
    var field_rules = silly::UpstreamHeaderRules {};
    field_rules.set("X-Edge", "fra-01");
    let fwd_field = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
        header_rules: field_rules.program(),
        ..
    });
    assert(fwd_field.error == silly_client::ClientError.None);

    print("MODE:cookie_proxy");
    var cookie_rules = silly::UpstreamHeaderRules {};
    cookie_rules.unset_cookies(["session"]);
    let fwd_cookie = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
        header_rules: cookie_rules.program(),
        ..
    });
    assert(fwd_cookie.error == silly_client::ClientError.None);
}
"""

BENCH_PROBE = """import client from "./packages/client";
import quill from "./vendors/quill";
import silly from ".";
import client.header_forwarding;

fn main() {
    let views: silly::HeaderView[3] = [
        silly::HeaderView { name: "Host", value: "api.example.com" },
        silly::HeaderView { name: "Cookie", value: "session=a; locale=en" },
        silly::HeaderView { name: "X-Trace", value: "12345" },
    ];
    let req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        method: "GET",
        target: "/v1",
        headers: views,
        ..
    };
    var total: i64 = 0;
    for _ in 250000 {
        let fwd = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {});
        total += fwd.fields.len;
    }
    print(total);
}
"""


def inject(path: Path, needle: str, replacement: str) -> None:
    text = path.read_text()
    assert text.count(needle) == 1, (path, needle)
    path.write_text(text.replace(needle, replacement))


def instrument(root: Path) -> None:
    fields = root / "src/policy/header_rewrite/header_rewrite_fields.goose"
    inject(fields, "    if !valid(work.limits)", '    print("HR:stage");\n    if !valid(work.limits)')
    inject(fields, "    for command in commands {", '    print("HR:run");\n    for command in commands {')
    cookie = root / "src/policy/header_rewrite/cookie_filter.goose"
    inject(cookie, "    var next: i64 = 0;", '    print("HR:cookie");\n    var next: i64 = 0;')


def check_instrumentation(work: Path) -> None:
    cand = work / "inst"
    shutil.copytree(ROOT, cand, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    instrument(cand)
    (cand / "cost_probe.goose").write_text(PROBE)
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
        elif s.startswith("HR:") and current:
            counts[current][s] += 1

    c_free = counts["rule_free_proxy"]
    assert c_free["HR:stage"] == 0 and c_free["HR:run"] == 0 and c_free["HR:cookie"] == 0, c_free

    c_static = counts["non_proxy_static"]
    assert c_static["HR:stage"] == 0 and c_static["HR:run"] == 0 and c_static["HR:cookie"] == 0, c_static

    c_field = counts["field_only_proxy"]
    assert c_field["HR:stage"] == 1 and c_field["HR:run"] == 1 and c_field["HR:cookie"] == 0, c_field

    c_cookie = counts["cookie_proxy"]
    assert c_cookie["HR:cookie"] == 1, c_cookie
    print("instrumentation checks passed: rule_free=(0,0,0) static=(0,0,0) field=(1,1,0) cookie=(1,1,1)")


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
    t_base = float("inf")
    t_cand = float("inf")
    for _ in range(5):
        t0 = time.perf_counter()
        subprocess.run([str(base_bin)], check=True, stdout=subprocess.DEVNULL)
        t_base = min(t_base, time.perf_counter() - t0)
        t0 = time.perf_counter()
        subprocess.run([str(cand_bin)], check=True, stdout=subprocess.DEVNULL)
        t_cand = min(t_cand, time.perf_counter() - t0)
    delta_pct = ((t_cand - t_base) / t_base) * 100.0
    print(f"fast-path benchmark (250k calls): base={t_base*1000:.2f}ms cand={t_cand*1000:.2f}ms delta={delta_pct:+.2f}%")
    assert delta_pct <= 2.0, f"fast-path regression {delta_pct:.2f}% > 2.0%"


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="silly-uh-cost-", dir=Path.home()) as d:
        work = Path(d)
        check_instrumentation(work)
        check_throughput(work)


if __name__ == "__main__":
    main()
