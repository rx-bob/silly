#!/usr/bin/env python3
"""Struct layout, directory-entry cap, and file/function line-cap checks for Http3Admission."""

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "888218d12b42b19ba2a0866a1b1b85e5f140fad4"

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
    "src/http3/session",
    "packages/quic",
    "packages/quic/native",
    "cmd/silly-server/http3",
    "cmd/silly-server/configuration",
    "laws/http3/admission",
    "proofs/http3/admission",
    "tests/saul/http3/admission",
]

TOUCHED_GOOSE_FILES = [
    "cmd/silly-server/configuration/types.goose",
    "cmd/silly-server/directives.goose",
    "cmd/silly-server/http3/config.goose",
    "cmd/silly-server/http3/conns.goose",
    "cmd/silly-server/http3/dispatch.goose",
    "cmd/silly-server/http3/runtime.goose",
    "cmd/silly-server/prepare.goose",
    "cmd/silly-server/worker.goose",
    "packages/quic/provider.goose",
    "packages/quic/quic.goose",
    "src/http3/http3.goose",
    "src/http3/session/admission.goose",
    "src/http3/session/connection.goose",
    "src/http3/session/drain.goose",
    "src/http3/session/options.goose",
    "tests/saul/http3/admission/replay.goose",
    "tests/saul/http3/admission/subject.goose",
]

TOUCHED_C_FILES = [
    "packages/quic/native/quic_conn.c",
    "packages/quic/native/quic_engine.c",
    "packages/quic/native/quic_flow.c",
    "packages/quic/native/quic_udp.c",
    "tests/saul/http3/admission/fixture_flow.c",
    "tests/saul/http3/admission/fixture_flow_drain.c",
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


def check_struct_growth() -> None:
    """Assert 0B growth on all 7 hot structs compared to BASE_COMMIT."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        base_dir = tmp / "base"
        base_dir.mkdir()

        base_tar = tmp / "base.tar"
        with base_tar.open("wb") as f:
            subprocess.run(["git", "archive", BASE_COMMIT], cwd=ROOT, stdout=f, check=True)
        subprocess.run(["tar", "-xf", str(base_tar), "-C", str(base_dir)], check=True)
        shutil.rmtree(base_dir / "vendors", ignore_errors=True)
        (base_dir / "vendors").symlink_to(ROOT / "vendors")

        base_sizes = measure_goose_structs(base_dir, tmp / "base_probe.c")
        try:
            cand_sizes = measure_goose_structs(ROOT, tmp / "cand_probe.c")
        finally:
            (ROOT / "layout_probe.goose").unlink(missing_ok=True)

    for name in (
        "Connection",
        "Context",
        "RoutePlan",
        "Request",
        "ForwardPolicy",
        "ForwardHeaders",
        "ServerOptions",
    ):
        delta = cand_sizes[name] - base_sizes[name]
        print(f"{name}: base={base_sizes[name]} cand={cand_sizes[name]} delta={delta:+d}B")
        assert delta == 0, f"{name} grew by {delta}B (expected 0B)"


def max_c_fn_lines(path: Path) -> tuple[int, str]:
    """Return (max_lines, fn_header) for C functions in path."""
    lines = path.read_text().splitlines()
    best = (0, "")
    i = 0
    while i < len(lines):
        m = re.match(r"^(?:static\s+)?[a-zA-Z_][a-zA-Z0-9_\s\*]+\(([^;]*)\)\s*\{", lines[i])
        if m:
            start = i
            depth = 0
            started = False
            while i < len(lines):
                depth += lines[i].count("{") - lines[i].count("}")
                if "{" in lines[i]:
                    started = True
                i += 1
                if started and depth <= 0:
                    break
            if i - start > best[0]:
                best = (i - start, lines[start].strip()[:48])
        else:
            i += 1
    return best


def max_goose_fn_lines(path: Path) -> tuple[int, str]:
    """Return (max_lines, fn_name) for Goose functions in path."""
    lines = path.read_text().splitlines()
    best = (0, "")
    i = 0
    while i < len(lines):
        m = re.match(r"^(?:pub\s+)?fn\s+([A-Za-z0-9_]+)", lines[i])
        if m:
            name = m.group(1)
            start = i
            depth = 0
            started = False
            while i < len(lines):
                depth += lines[i].count("{") - lines[i].count("}")
                if "{" in lines[i]:
                    started = True
                i += 1
                if started and depth <= 0:
                    break
            if i - start > best[0]:
                best = (i - start, name)
        else:
            i += 1
    return best


def check_caps() -> None:
    """Enforce directory entry caps and Goose/C file and function line caps."""
    for rel in DIR_CAPS:
        d = ROOT / rel
        non_dir = [p for p in d.iterdir() if not p.name.startswith(".") and not p.is_dir()]
        print(f"dir {rel}: {len(non_dir)} non-dir entries (limit 10)")
        assert len(non_dir) <= 10, f"{rel} has {len(non_dir)} non-dir entries > 10"

    for rel in TOUCHED_GOOSE_FILES:
        p = ROOT / rel
        lines = len(p.read_text().splitlines())
        fn_len, fn_name = max_goose_fn_lines(p)
        print(f"goose {rel}: {lines} lines (limit 500), max_fn={fn_len} lines ({fn_name}, limit 70)")
        assert lines <= 500, f"{rel} has {lines} lines > 500"
        assert fn_len <= 70, f"{rel} fn {fn_name} has {fn_len} lines > 70"

    for rel in TOUCHED_C_FILES:
        p = ROOT / rel
        lines = len(p.read_text().splitlines())
        fn_len, fn_name = max_c_fn_lines(p)
        print(f"c {rel}: {lines} lines (limit 400), max_fn={fn_len} lines ({fn_name}, limit 80)")
        assert lines <= 400, f"{rel} has {lines} lines > 400"
        assert fn_len <= 80, f"{rel} fn {fn_name} has {fn_len} lines > 80"


def main() -> None:
    check_struct_growth()
    check_caps()
    print("http3/admission layout.py passed")


if __name__ == "__main__":
    main()
