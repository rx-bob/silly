#!/usr/bin/env python3
import os
import re
import resource
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]

BENCH_GOOSE = """import quill from "{quill}";
import silly from "{silly}";

import os;
import std;

import silly.src.transport.listen_endpoints;
import silly.src.transport.transport;

struct CostTag {{
}}

fn fast_mock(host: const u8[:], port: i32) -> silly::ResolveOutput {{
    var out = silly::ResolveOutput {{
    }};
    var ep = silly_transport::Endpoint {{
        family: 4,
        port: port,
        ..
    }};
    ep.address[0] = 127;
    ep.address[3] = 1;
    out.endpoints.push(ep);
    return out;
}}

thread_fn cost_worker(start: silly::ResolverWorkerStart) {{
    silly::resolver_worker_loop<CostTag>(start, fast_mock);
}}

fn main() {{
    var r = silly::Resolver<CostTag> {{
    }};
    assert(silly::resolver_init(r, silly::ResolverOptions {{
        max_threads: 4,
        max_pending: 64,
        timeout_ms: 5000,
        ..
    }}).ok);

    let t0 = silly_transport::monotonic_ms().count;
    for i in 20000 {{
        let sub = silly::resolver_submit_with(r, "127.0.0.1", 443, t0, i, cost_worker);
        assert(sub.kind == silly::ResolverSubmitKind.Immediate);
    }}
    let t1 = silly_transport::monotonic_ms().count;
    assert(r.spawned_workers == 0);
    print("numeric_ms=", t1 - t0, "\\n");

    var ev = silly::ResolverEvent {{
    }};
    for i in 5000 {{
        let sub = silly::resolver_submit_with(r, "bench.example", 80, t1, i, cost_worker);
        assert(sub.kind == silly::ResolverSubmitKind.Pending);
        if i % 2 == 0 {{
            let _ = silly::resolver_cancel(r, sub.ticket);
        }} else {{
            var got = false;
            for step in 200 {{
                if silly::resolver_poll_with(r, t1, ev, cost_worker) {{
                    got = true;
                    break;
                }}
                let wake = silly::resolver_wake_descriptor(r);
                let fds: i32[1] = [wake.fd];
                let interests: i32[1] = [silly_transport::READ];
                var events: i32[1] = [0];
                let _ = silly_transport::poll(fds, interests, events, 5);
            }}
            assert(got);
        }}
    }}
    while silly::resolver_poll_with(r, t1, ev, cost_worker) {{
    }}
    let wake = silly::resolver_wake_descriptor(r);
    let fds: i32[1] = [wake.fd];
    let interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    let _ = silly_transport::poll(fds, interests, events, 2000);

    let s0 = silly_transport::monotonic_ms().count;
    assert(silly::resolver_stop(r));
    let s1 = silly_transport::monotonic_ms().count;
    print("stop_ms=", s1 - s0, "\\n");
}}
"""


def check_static_zero_alloc():
    resolver_dir = ROOT / "src/transport/resolver"
    files = sorted(resolver_dir.glob("*.goose"))
    assert len(files) == 5, f"expected 5 resolver files, got {len(files)}"
    for p in files:
        text = p.read_text()
        assert "[>..]" not in text, f"{p} contains [>..]"
        assert not re.search(r"\bstr\s*\(", text), f"{p} contains str("
    print(f"Static zero-alloc scan OK ({len(files)} files, 0 [>..], 0 str())")


def main():
    check_static_zero_alloc()
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        goose_home = td_path / "goose"
        goose_home.mkdir()
        env = os.environ.copy()
        env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
        env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
        env["GOOSE_HOME"] = str(goose_home)

        bench_src = td_path / "bench.goose"
        bench_src.write_text(
            BENCH_GOOSE.format(
                quill=str(ROOT / "vendors/quill"),
                silly=str(ROOT),
            )
        )
        bench_bin = td_path / "bench"
        subprocess.run(
            ["goose", "build", str(bench_src), "-O2", "--offline", "-o", str(bench_bin)],
            cwd=ROOT,
            env=env,
            check=True,
        )

        ru_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        t0 = time.monotonic()
        res = subprocess.run([str(bench_bin)], cwd=ROOT, env=env, text=True, capture_output=True, check=True)
        wall = time.monotonic() - t0
        ru_after = resource.getrusage(resource.RUSAGE_CHILDREN)

        cpu_s = (ru_after.ru_utime - ru_before.ru_utime) + (ru_after.ru_stime - ru_before.ru_stime)
        num_m = re.search(r"numeric_ms=(\d+)", res.stdout)
        stop_m = re.search(r"stop_ms=(\d+)", res.stdout)
        assert num_m and stop_m, f"unexpected bench output: {res.stdout!r}"
        numeric_ms = int(num_m.group(1))
        stop_ms = int(stop_m.group(1))
        numeric_us = (numeric_ms * 1000.0) / 20000.0

        assert numeric_us < 5.0, f"numeric fast-path {numeric_us:.3f}us (>= 5us)"
        assert cpu_s < 0.25, f"2s idle + 5k cycles CPU {cpu_s:.3f}s (>= 0.25s)"
        assert stop_ms < 200, f"resolver_stop took {stop_ms}ms (>= 200ms)"
        print(
            f"cost.py OK: numeric={numeric_us:.3f}us/op, cpu={cpu_s:.3f}s (wall={wall:.2f}s), "
            f"stop={stop_ms}ms"
        )
        print("resolver cost.py passed")


if __name__ == "__main__":
    main()
