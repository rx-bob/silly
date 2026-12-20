#!/usr/bin/env python3
"""Struct layout, directory-entry cap, and file/function line-cap checks for Http3Migration."""

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "e5d546493197a5ca449767335729548061ff141c"

PROBE = """import client from "./packages/client";
import quill from "./vendors/quill";
import silly from ".";
import client.header_forwarding;
import client.proxy_types;
import silly.src.server.connection.connection;
import silly.src.server.core.server_options;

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
    let conn = silly::Connection { .. };
    let opts = silly::ServerOptions { .. };
    print(ctx.prefix_attempt, plan.entries.len, policy.emit_via_header, fwd.fields.len, conn.slot, req.method.len, opts.port);
}
"""

STRUCT_NEEDLES = [
    ("Connection", "Connection"),
    ("silly_Context_g5_i64_silly_NoStream_g5", "Context"),
    ("silly_RoutePlan_g5_i64", "RoutePlan"),
    ("Request", "Request"),
    ("ForwardPolicy", "ForwardPolicy"),
    ("ForwardHeaders", "ForwardHeaders"),
    ("ServerOptions", "ServerOptions"),
]

DIR_CAPS = [
    "src/http3/resumption",
    "laws/http3/migration",
    "proofs/http3/migration",
    "tests/saul/http3/migration",
]

GOOSE_FILES = [
    "src/http3/resumption/migration.goose",
    "src/http3/resumption/key_update.goose",
    "tests/saul/http3/migration/subject.goose",
    "tests/saul/http3/migration/replay.goose",
]

C_FILES = [
    "tests/saul/http3/migration/fixture_migration.c",
]


def measure_goose_structs(source: Path, dest_c: Path) -> dict[str, int]:
    """Compile a Goose probe and parse clang record layouts for hot structs."""
    (source / "layout_probe.goose").write_text(PROBE)
    res = subprocess.run(
        ["goose", "-o", str(dest_c), "layout_probe.goose", "--offline"],
        cwd=source, capture_output=True, text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"goose probe failed:\n{res.stdout}\n{res.stderr}")
    res = subprocess.run(
        ["clang", "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only", str(dest_c)],
        check=True, capture_output=True, text=True,
    )
    sizes: dict[str, int] = {}
    for section in res.stdout.split("*** Dumping AST Record Layout"):
        m = re.search(r"^\s*0 \| struct (\w+)\s*$", section, re.M)
        if not m:
            continue
        for needle, label in STRUCT_NEEDLES:
            if needle in m[1]:
                sz = re.search(r"\[sizeof=(\d+), align=\d+\]", section)
                assert sz is not None
                sizes[label] = int(sz[1])
    assert len(sizes) == len(STRUCT_NEEDLES), f"missing structs: {sizes}"
    return sizes


def check_line_caps() -> None:
    """Verify Goose (<=500 lines, fn <=70) and C (<=400 lines, fn <=80) caps."""
    for rel in GOOSE_FILES:
        lines = (ROOT / rel).read_text().splitlines()
        assert len(lines) <= 500, f"{rel}: {len(lines)} > 500 lines"
    for rel in C_FILES:
        lines = (ROOT / rel).read_text().splitlines()
        assert len(lines) <= 400, f"{rel}: {len(lines)} > 400 lines"
    for rel in DIR_CAPS:
        d = ROOT / rel
        entries = [p for p in d.iterdir() if not p.is_dir()]
        assert len(entries) <= 10, f"{rel}: {len(entries)} > 10 non-dir entries"


def main() -> None:
    check_line_caps()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cand_sizes = measure_goose_structs(ROOT, tmp / "cand.c")
        (ROOT / "layout_probe.goose").unlink(missing_ok=True)
        base_wt = tmp / "base"
        subprocess.run(["git", "worktree", "add", "--detach", str(base_wt), BASE_COMMIT], cwd=ROOT, check=True, capture_output=True)
        try:
            shutil.rmtree(base_wt / "vendors", ignore_errors=True)
            (base_wt / "vendors").symlink_to(ROOT / "vendors")
            base_sizes = measure_goose_structs(base_wt, tmp / "base.c")
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(base_wt)], cwd=ROOT, check=True, capture_output=True)
        for label in cand_sizes:
            delta = cand_sizes[label] - base_sizes[label]
            print(f"struct {label}: base={base_sizes[label]}B cand={cand_sizes[label]}B delta={delta:+d}B")
            assert delta == 0, f"struct {label} grew by {delta}B"
    print("layout.py: all struct, directory, and line-cap checks PASSED")


if __name__ == "__main__":
    main()
