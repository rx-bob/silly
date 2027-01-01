#!/usr/bin/env python3
"""Struct layout, etiquette, and decoupling checks for forward CONNECT proxy."""

import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "0c0e6205d3260c62cc345cbd644ada31789795d4"

PROTECTED_STRUCTS = {
    "ServerOptions": "src/server/core/server_options.goose",
    "Connection": "src/server/connection/connection.goose",
    "Context": "src/handlers/context.goose",
    "Request": "src/request/forms/request.goose",
    "Response": "src/response/response.goose",
    "RoutePlan": "src/routing/types/route_types.goose",
    "Router": "src/routing/types/route_types.goose",
    "RouteEntry": "src/routing/types/route_types.goose",
    "H2RequestSlot": "src/http2/session/connection.goose",
    "H2OwnerStorage": "src/http2/session/connection.goose",
    "StreamSlot": "src/streaming/core/stream_driver.goose",
    "StreamStart": "src/streaming/core/stream_contract.goose",
    "ExecWork": "src/runtime/execution/executor_types.goose",
    "PrefixIndexProbe": "src/streaming/core/stream_contract.goose",
    "ProxyOptions": "packages/client/proxy_types.goose",
    "ClientOptions": "packages/client/types.goose",
    "RequestOptions": "packages/client/request.goose",
    "FlatResponsePolicyState": "src/policy/response_policy_types.goose",
    "ResponsePolicyEntry": "src/policy/response_policy_types.goose",
    "ResponsePolicyState": "src/policy/response_policy_types.goose",
}

PREFIX_PRESERVED_STRUCTS = {
    "Config": "cmd/silly-server/config.goose",
    "HostConfig": "cmd/silly-server/configuration/types.goose",
    "PathConfig": "cmd/silly-server/configuration/types.goose",
    "Settings": "cmd/silly-server/configuration/types.goose",
}

FORBIDDEN_CHANGED_EXACT = {
    "cmd/silly-server/prepare_settings.goose",
    "cmd/silly-server/descriptor_budget.goose",
    "cmd/silly-server/worker.goose",
}


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=True, **kw)


def parse_struct_fields(text, struct_name):
    m = re.search(rf"^\s*(?:root\s+)?struct\s+{re.escape(struct_name)}\b[^{{]*\{{", text, re.M)
    if not m:
        raise AssertionError(f"struct {struct_name} not found")
    pos = m.end()
    depth = 1
    body = []
    while pos < len(text) and depth > 0:
        ch = text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                break
        if depth == 1:
            body.append(ch)
        pos += 1
    fields = []
    for line in "".join(body).splitlines():
        s = line.strip()
        if not s or s.startswith("//"):
            continue
        fm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:", s)
        if fm:
            fields.append(fm.group(1))
    return fields


def dump_c_struct_size(rel_path, struct_name):
    cpath = os.environ.get("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    inc = []
    for p in cpath.split(":"):
        if p:
            inc.extend(["-I", p])
    res = run(["clang", *inc, "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only", rel_path])
    pat = re.compile(rf"struct {re.escape(struct_name)}\b[\s\S]*?sizeof=(\d+)")
    m = pat.search(res.stdout)
    assert m, f"could not find sizeof({struct_name}) in {rel_path}"
    return int(m.group(1))


def check_c_sizeof():
    client_sz = dump_c_struct_size("packages/client/native/client.c", "client_slot")
    files_sz = dump_c_struct_size("native/files.c", "files_slot")
    compress_sz = dump_c_struct_size("native/compress_codecs.c", "compress_slot")
    assert client_sz == 140304, f"client_slot={client_sz}"
    assert files_sz == 41120, f"files_slot={files_sz}"
    assert compress_sz == 144, f"compress_slot={compress_sz}"
    print(f"C sizeof OK: client_slot={client_sz} files_slot={files_sz} compress_slot={compress_sz}")


def check_pure_goose_and_diff():
    changed = run(["git", "diff", "--name-only", f"{BASE_COMMIT}..HEAD"]).stdout.splitlines()
    for path in changed:
        assert not path.startswith("native/"), f"native/ touched: {path}"
        assert not path.startswith("packages/"), f"packages/ touched: {path}"
        assert not path.endswith((".c", ".h", ".build")), f"native/build file touched: {path}"
        assert path not in FORBIDDEN_CHANGED_EXACT, f"forbidden file touched: {path}"
        if path.endswith(".goose") and (ROOT / path).exists():
            lines = (ROOT / path).read_text().splitlines()
            assert len(lines) <= 500, f"{path} has {len(lines)} lines (> 500)"
            for idx, line in enumerate(lines, 1):
                assert len(line) <= 120, f"{path}:{idx} exceeds 120 cols ({len(line)})"
                assert not line.lstrip().startswith("//"), f"{path}:{idx} has // comment"
    print(f"Pure-Goose & etiquette OK ({len(changed)} changed files)")


def check_tunnel_caps():
    fn_pat = re.compile(r"^\s*(?:pub\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b")
    for rel_dir in ("src/tunnel", "src/tunnel/connect"):
        d = ROOT / rel_dir
        if not d.exists():
            continue
        for p in sorted(d.glob("*.goose")):
            lines = p.read_text().splitlines()
            i = 0
            while i < len(lines):
                m = fn_pat.match(lines[i])
                if not m:
                    i += 1
                    continue
                fn_name = m.group(1)
                depth = 0
                started = False
                start = i
                while i < len(lines):
                    for ch in lines[i]:
                        if ch == "{":
                            depth += 1
                            started = True
                        elif ch == "}":
                            depth -= 1
                    if started and depth <= 0:
                        break
                    i += 1
                fn_len = i - start + 1
                assert fn_len <= 70, f"{p.relative_to(ROOT)}:{fn_name} has {fn_len} lines (> 70)"
                i += 1
    connect_dir = ROOT / "src/tunnel/connect"
    if connect_dir.exists():
        for p in sorted(connect_dir.glob("*.goose")):
            text = p.read_text()
            assert "[>..]" not in text, f"{p.relative_to(ROOT)} uses [>..] dynamic buffer"
            assert not re.search(r"\bstr\s*\(", text), f"{p.relative_to(ROOT)} calls str()"
    print("Tunnel function & hot-path caps OK")


def check_structs():
    for name, rel in PROTECTED_STRUCTS.items():
        base_text = run(["git", "show", f"{BASE_COMMIT}:{rel}"]).stdout
        cur_text = (ROOT / rel).read_text()
        assert parse_struct_fields(base_text, name) == parse_struct_fields(cur_text, name), (
            f"protected struct {name} changed in {rel}"
        )
    for name, rel in PREFIX_PRESERVED_STRUCTS.items():
        base_text = run(["git", "show", f"{BASE_COMMIT}:{rel}"]).stdout
        cur_text = (ROOT / rel).read_text()
        base_fields = parse_struct_fields(base_text, name)
        cur_fields = parse_struct_fields(cur_text, name)
        assert cur_fields[: len(base_fields)] == base_fields, (
            f"prefix-preserved struct {name} broke prefix in {rel}"
        )
    print("Protected structs (+0B) and prefix-preserved structs OK")


CAPPED_DIRS = [
    "src/tunnel",
    "src/tunnel/connect",
    "cmd/silly-server/configuration",
    "cmd/silly-server/configuration/connect",
    "tests/saul/proxy/forward-connect",
    "laws/proxy/forward-connect",
    "proofs/proxy/forward-connect",
    "tests/proxy/forward-connect",
    "tests/standalone/forward-connect",
]


def check_dirs_and_decoupling():
    for rel in CAPPED_DIRS:
        d = ROOT / rel
        if d.exists():
            non_dirs = [p for p in d.iterdir() if not p.is_dir()]
            assert len(non_dirs) <= 10, f"{rel} has {len(non_dirs)} non-dir files (> 10)"
    for name in ("types.goose", "parse.goose"):
        p = ROOT / "cmd/silly-server/configuration/connect" / name
        if p.exists():
            text = p.read_text()
            for forbidden in ("prepare", "privilege", "tls", "quic", "worker"):
                assert not re.search(rf"^\s*import\s+.*\b{forbidden}\b", text, re.M), (
                    f"{p.relative_to(ROOT)} imports forbidden {forbidden}"
                )
    for name in ("connect_types.goose", "connect_addr.goose", "connect_acl.goose", "connect_eyeballs.goose"):
        p = ROOT / "src/tunnel/connect" / name
        if p.exists():
            text = p.read_text()
            for forbidden in ("src.server", "src.policy"):
                assert forbidden not in text, f"{p.relative_to(ROOT)} imports forbidden {forbidden}"
    print("Directory caps & import decoupling OK")


def check_no_rank_tokens():
    branch = run(["git", "rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    log = run(["git", "log", f"{BASE_COMMIT}..HEAD", "--format=%s"]).stdout
    pat = re.compile(r"(?:\brank\s*\d+\b|\brank\d+\b)", re.I)
    assert not pat.search(branch), f"rank token in branch: {branch}"
    assert not pat.search(log), f"rank token in commit log: {log}"
    print("No rank tokens OK")


def main():
    check_c_sizeof()
    check_pure_goose_and_diff()
    check_tunnel_caps()
    check_structs()
    check_dirs_and_decoupling()
    check_no_rank_tokens()
    print("forward-connect layout.py passed")


if __name__ == "__main__":
    main()
