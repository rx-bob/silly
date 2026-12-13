#!/usr/bin/env python3
"""Struct layout, directory-entry cap, and file/function line-cap checks for ReverseTunnel."""

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "5d67f6a"

PROBE = """import client from "./packages/client";
import quill from "./vendors/quill";
import silly from ".";
import client.header_forwarding;
import client.proxy_types;
import silly.src.server.connection.connection;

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
    print(ctx.prefix_attempt, plan.entries.len, policy.emit_via_header, fwd.fields.len, conn.slot);
}
"""

STRUCT_NEEDLES = [
    ("silly_Context_g5_i64_silly_NoStream_g5", "Context"),
    ("silly_RoutePlan_g5_i64", "RoutePlan"),
    ("ForwardPolicy", "ForwardPolicy"),
    ("ForwardHeaders", "ForwardHeaders"),
    ("Connection", "Connection"),
]

DIR_CAPS = [
    "src/tunnel",
    "packages/tls/native",
    "packages/client/native",
    "packages/client/native_tunnel",
    "packages/client/tunnel",
    "cmd/silly-server/configuration",
    "tests/saul/proxy/reverse-tunnel",
]

NEW_GOOSE_FILES = [
    "src/tunnel/tunnel.goose",
    "src/tunnel/tunnel_h2.goose",
    "src/tunnel/tunnel_handshake.goose",
    "src/tunnel/tunnel_io.goose",
    "src/tunnel/tunnel_slots.goose",
    "src/tunnel/tunnel_types.goose",
    "packages/client/tunnel/dial.goose",
    "packages/client/tunnel/handshake.goose",
    "packages/client/tunnel/lease.goose",
    "packages/client/tunnel/tunnel.goose",
    "packages/client/tunnel/types.goose",
    "packages/client/tunnel/ws_crypto.goose",
]

NEW_C_FILES = [
    "native/tunnel_socket.c",
    "packages/tls/native/client_tls.c",
    "packages/client/native_tunnel/pool_tunnel.inc",
    "tests/saul/proxy/reverse-tunnel/fixture.c",
]


def measure_client_slot() -> int:
    cpath = os.environ.get("CPATH", "/opt/homebrew/opt/openssl@3/include")
    cmd = ["clang", "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only"]
    for inc in cpath.split(":"):
        if inc:
            cmd.extend(["-I", inc])
    cmd.append(str(ROOT / "packages/client/native/client.c"))
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    for section in res.stdout.split("*** Dumping AST Record Layout"):
        if re.search(r"^\s*0 \| struct client_slot\s*$", section, re.M):
            sz = re.search(r"\[sizeof=(\d+), align=\d+\]", section)
            assert sz is not None
            return int(sz[1])
    raise RuntimeError("struct client_slot not found in clang layout dump")


def measure_goose_structs(source: Path, dest_c: Path) -> dict[str, int]:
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
    slot_sz = measure_client_slot()
    print(f"sizeof(struct client_slot) = {slot_sz}")
    assert slot_sz == 140304, f"expected sizeof(struct client_slot) == 140304, got {slot_sz}"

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

    for name in ("Context", "ForwardPolicy", "ForwardHeaders"):
        delta = cand_sizes[name] - base_sizes[name]
        print(f"{name}: base={base_sizes[name]} cand={cand_sizes[name]} delta={delta:+d}B")
        assert delta == 0, f"{name} grew by {delta}B (expected 0B)"

    delta_rp = cand_sizes["RoutePlan"] - base_sizes["RoutePlan"]
    print(f"RoutePlan: base={base_sizes['RoutePlan']} cand={cand_sizes['RoutePlan']} delta={delta_rp:+d}B")
    assert 0 <= delta_rp <= 8, f"RoutePlan delta {delta_rp}B out of [0, 8]"

    delta_conn = cand_sizes["Connection"] - base_sizes["Connection"]
    print(f"Connection: base={base_sizes['Connection']} cand={cand_sizes['Connection']} delta={delta_conn:+d}B")
    assert 0 <= delta_conn <= 8, f"Connection delta {delta_conn}B out of [0, 8]"


def max_c_fn_lines(path: Path) -> tuple[int, str]:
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
    for rel in DIR_CAPS:
        d = ROOT / rel
        non_dir = [p for p in d.iterdir() if not p.name.startswith(".") and not p.is_dir()]
        print(f"dir {rel}: {len(non_dir)} non-dir entries (limit 10)")
        assert len(non_dir) <= 10, f"{rel} has {len(non_dir)} non-dir entries > 10"

    for rel in NEW_GOOSE_FILES:
        p = ROOT / rel
        lines = len(p.read_text().splitlines())
        fn_len, fn_name = max_goose_fn_lines(p)
        print(f"goose {rel}: {lines} lines (limit 500), max_fn={fn_len} lines ({fn_name}, limit 70)")
        assert lines <= 500, f"{rel} has {lines} lines > 500"
        assert fn_len <= 70, f"{rel} fn {fn_name} has {fn_len} lines > 70"

    for rel in NEW_C_FILES:
        p = ROOT / rel
        lines = len(p.read_text().splitlines())
        fn_len, fn_name = max_c_fn_lines(p)
        print(f"c {rel}: {lines} lines (limit 400), max_fn={fn_len} lines ({fn_name}, limit 80)")
        assert lines <= 400, f"{rel} has {lines} lines > 400"
        assert fn_len <= 80, f"{rel} fn {fn_name} has {fn_len} lines > 80"


def main() -> None:
    check_struct_growth()
    check_caps()
    print("reverse-tunnel layout.py passed")


if __name__ == "__main__":
    main()
