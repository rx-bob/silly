#!/usr/bin/env python3
"""Check struct byte footprints vs baseline 301c52c and enforce repo etiquette caps."""
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "301c52c"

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
    ("silly_Context_g5_i64_silly_NoStream_g5", "Context", 16),
    ("silly_RoutePlan_g5_i64", "RoutePlan", 0),
    ("ForwardPolicy", "ForwardPolicy", 0),
    ("ForwardHeaders", "ForwardHeaders", 0),
]

TOUCHED_GOOSE = [
    "src/handlers/context.goose",
    "src/routing/server/route_server.goose",
    "packages/client/client.goose",
    "packages/client/location_rewrite.goose",
    "packages/client/native.goose",
    "packages/client/proxy_types.goose",
    "packages/client/proxy.goose",
    "packages/client/proxy_metadata.goose",
    "cmd/silly-server/directives.goose",
    "cmd/silly-server/site.goose",
    "cmd/silly-server/configuration/types.goose",
    "cmd/silly-server/configuration/extensions.goose",
    "cmd/silly-server/configuration/members.goose",
    "cmd/silly-server/configuration/scopes.goose",
    "cmd/silly-server/backends/configuration.goose",
    "cmd/silly-server/backends/resources.goose",
    "cmd/silly-server/backends/handler.goose",
    "tests/client/proxy/location_rewrite/location_rewrite_test.goose",
    "tests/standalone/header_rewrite/proxy_config_test.goose",
    "tests/standalone/backends/lifecycle_test.goose",
    "tests/saul/proxy/location-rewrite/subject.goose",
    "tests/saul/proxy/location-rewrite/replay.goose",
]

DIRS_CHECK = [
    "src/handlers",
    "src/routing/server",
    "cmd/silly-server/configuration",
    "cmd/silly-server/backends",
    "tests/client/proxy",
    "tests/client/proxy/location_rewrite",
    "tests/saul/proxy/location-rewrite",
]


def measure_goose(source: Path, destination: Path) -> dict[str, int]:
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


def measure_client_slot(source: Path) -> int:
    cpath = os.environ.get("CPATH", "/opt/homebrew/opt/openssl@3/include")
    cmd = ["clang", "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only"]
    for inc in cpath.split(":"):
        if inc:
            cmd.extend(["-I", inc])
    cmd.append(str(source / "packages/client/native/client.c"))
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    for section in res.stdout.split("*** Dumping AST Record Layout"):
        if re.search(r"^\s*0 \| struct client_slot\s*$", section, re.M):
            sz = re.search(r"\[sizeof=(\d+), align=\d+\]", section)
            assert sz is not None
            return int(sz[1])
    raise RuntimeError("struct client_slot not found in clang layout dump")


def check_etiquette() -> None:
    for rel in TOUCHED_GOOSE:
        p = ROOT / rel
        lines = p.read_text().splitlines()
        assert len(lines) <= 500, f"{rel}: {len(lines)} > 500 lines"
        for i, line in enumerate(lines, 1):
            assert len(line) <= 120, f"{rel}:{i} {len(line)} > 120 chars"
            assert not line.endswith(" ") and not line.endswith("\t"), f"{rel}:{i} trailing whitespace"
    for drel in DIRS_CHECK:
        d = ROOT / drel
        files = [f for f in d.iterdir() if f.is_file()]
        assert len(files) <= 10, f"{drel}: {len(files)} > 10 files"
    print(f"etiquette checks passed ({len(TOUCHED_GOOSE)} files, {len(DIRS_CHECK)} dirs)")


def main() -> None:
    check_etiquette()
    with tempfile.TemporaryDirectory(prefix="silly-lr-layout-", dir=Path.home()) as d:
        work = Path(d)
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
        before = measure_goose(base, work / "base.c")
        after = measure_goose(cand, work / "cand.c")
        before["client_slot"] = measure_client_slot(base)
        after["client_slot"] = measure_client_slot(cand)
        for _, label, max_delta in NAMES + [("", "client_slot", 8)]:
            delta = after[label] - before[label]
            print(f"{label}: {before[label]} -> {after[label]} ({delta:+d}) bytes")
            assert delta <= max_delta, f"{label} grew by {delta} > {max_delta}"


if __name__ == "__main__":
    main()
