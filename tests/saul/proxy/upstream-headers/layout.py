#!/usr/bin/env python3
"""Check struct byte footprints vs baseline 39686f3 and enforce repo etiquette caps."""
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "39686f3"
CAND_COMMIT = "301c52c"

PROBE = """import client from "./packages/client";
import quill from "./vendors/quill";
import silly from ".";
import client.header_forwarding;
import client.proxy_types;

fn main() {
    var out_fields: silly::HeaderField[>..] = [];
    var out_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    let req = silly::Request { method: "GET", target: "/", .. };
    var resp = silly::Response { header_fields: out_fields, header_bytes: out_bytes, output: output, .. };
    var app: i64 = 0;
    let ctx = silly::Context<i64, silly::NoStream> { request: req, response: resp, app: app, .. };
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> { entries: entries, segments: segments, bytes: bytes, .. };
    let plan = silly::prepare(router);
    let policy = silly_client::ForwardPolicy {};
    let fwd = silly_client::ForwardHeaders {};
    print(ctx.prefix_attempt, plan.entries.len, policy.emit_via_header, fwd.fields.len);
}
"""

NAMES = [
    ("silly_Context_g5_i64_silly_NoStream_g5", "Context", 32),
    ("silly_RoutePlan_g5_i64", "RoutePlan", 32),
    ("ForwardPolicy", "ForwardPolicy", 64),
    ("ForwardHeaders", "ForwardHeaders", 0),
]

TOUCHED_GOOSE = [
    "silly.goose",
    "src/policy/policy_ufcs.goose",
    "src/policy/header_rewrite/header_rewrite_types.goose",
    "src/policy/header_rewrite/header_rewrite.goose",
    "src/policy/header_rewrite/header_rewrite_fields.goose",
    "src/policy/header_rewrite/cookie_filter.goose",
    "src/policy/header_rewrite/upstream_rules.goose",
    "src/routing/types/route_types.goose",
    "src/routing/types/route_plan.goose",
    "src/routing/server/route_server.goose",
    "src/handlers/context.goose",
    "packages/client/forward_tokens.goose",
    "packages/client/header_forwarding.goose",
    "packages/client/proxy_types.goose",
    "packages/client/proxy.goose",
    "cmd/silly-server/directives.goose",
    "cmd/silly-server/config.goose",
    "cmd/silly-server/configuration/types.goose",
    "cmd/silly-server/configuration/header_rewrites.goose",
    "cmd/silly-server/configuration/scopes.goose",
    "cmd/silly-server/site.goose",
    "cmd/silly-server/prepare.goose",
    "cmd/silly-server/backends/resources.goose",
    "cmd/silly-server/backends/handler.goose",
]

DIRS_CHECK = [
    "src/policy/header_rewrite",
    "cmd/silly-server/configuration",
    "tests/client/proxy",
    "tests/client/proxy/upstream_headers",
    "tests/policy",
]


def measure(source: Path, destination: Path) -> dict[str, int]:
    (source / "layout_probe.goose").write_text(PROBE)
    subprocess.run(["goose", "-o", str(destination), "layout_probe.goose", "--offline"], cwd=source, check=True)
    res = subprocess.run(
        ["clang", "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only", str(destination)],
        check=True, capture_output=True, text=True,
    )
    sizes = {}
    for section in res.stdout.split("*** Dumping AST Record Layout"):
        m = re.search(r"^\s*0 \| struct (\w+)\s*$", section, re.M)
        if not m:
            continue
        for needle, label, _ in NAMES:
            if needle in m[1]:
                sz = re.search(r"\[sizeof=(\d+), align=\d+\]", section)
                sizes[label] = int(sz[1])
    assert len(sizes) == len(NAMES), sizes
    return sizes


def check_etiquette() -> None:
    for rel in TOUCHED_GOOSE:
        p = ROOT / rel
        lines = p.read_text().splitlines()
        assert len(lines) <= 500, f"{rel}: {len(lines)} > 500 lines"
        for i, line in enumerate(lines, 1):
            assert not line.endswith(" ") and not line.endswith("\t"), f"{rel}:{i} trailing whitespace"
    for drel in DIRS_CHECK:
        d = ROOT / drel
        files = [f for f in d.iterdir() if f.is_file()]
        assert len(files) <= 10, f"{drel}: {len(files)} > 10 files"
    print(f"etiquette checks passed ({len(TOUCHED_GOOSE)} files, {len(DIRS_CHECK)} dirs)")


def checkout_tree(work: Path, name: str, commit: str) -> Path:
    dest = work / name
    dest.mkdir()
    archive = work / f"{name}.tar"
    with archive.open("wb") as stream:
        subprocess.run(["git", "archive", commit], cwd=ROOT, stdout=stream, check=True)
    subprocess.run(["tar", "-xf", str(archive), "-C", str(dest)], check=True)
    shutil.copytree(ROOT / "vendors/quill", dest / "vendors/quill",
                    dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
    return dest


def main() -> None:
    check_etiquette()
    with tempfile.TemporaryDirectory(prefix="silly-uh-layout-", dir=Path.home()) as d:
        work = Path(d)
        base = checkout_tree(work, "base", BASE_COMMIT)
        cand = checkout_tree(work, "cand", CAND_COMMIT)
        before = measure(base, work / "base.c")
        after = measure(cand, work / "cand.c")
        for _, label, max_delta in NAMES:
            delta = after[label] - before[label]
            print(f"{label}: {before[label]} -> {after[label]} ({delta:+d}) bytes")
            assert delta <= max_delta, f"{label} grew by {delta} > {max_delta}"


if __name__ == "__main__":
    main()
