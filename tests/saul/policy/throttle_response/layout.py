#!/usr/bin/env python3
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "68bc966f9e31e8c345e6232944f4161cc19f188e"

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

CAPPED_DIRS = [
    "src/policy",
    "src/policy/throttle_response",
    "cmd/silly-server/configuration",
    "cmd/silly-server/configuration/directives",
    "cmd/silly-server/configuration/throttle_response",
    "tests/policy/throttle_response",
    "tests/standalone/throttle_response",
    "laws/policy/throttle_response",
    "proofs/policy/throttle_response",
    "tests/saul/policy/throttle_response",
    "laws/http",
]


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
        assert path != "cmd/silly-server/prepare_settings.goose", "prepare_settings.goose touched"
        if path.endswith(".goose") and (ROOT / path).exists():
            lines = (ROOT / path).read_text().splitlines()
            assert len(lines) <= 500, f"{path} has {len(lines)} lines (> 500)"
            for idx, line in enumerate(lines, 1):
                assert len(line) <= 120, f"{path}:{idx} exceeds 120 cols ({len(line)})"
    diff_text = run(["git", "diff", f"{BASE_COMMIT}..HEAD", "--", "*.goose"]).stdout
    removed_comments = set()
    added_comments = []
    for line in diff_text.splitlines():
        if line.startswith("-") and not line.startswith("---") and "//" in line[1:]:
            removed_comments.add(line[1:].strip())
        elif line.startswith("+") and not line.startswith("+++") and "//" in line[1:]:
            added_comments.append(line[1:].strip())
    net_added = [c for c in added_comments if c not in removed_comments]
    assert not net_added, f"added // comments in .goose diff: {net_added}"
    branch = run(["git", "rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    log = run(["git", "log", "--format=%s %b", f"{BASE_COMMIT}..HEAD"]).stdout
    rank_re = re.compile(r"(?i)\brank\s*67\b|#67\b")
    assert not rank_re.search(branch), f"rank token in branch: {branch}"
    assert not rank_re.search(log), "rank token in commit log"
    print(f"Pure Goose & etiquette diff checks OK ({len(changed)} changed files)")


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
        bf = parse_struct_fields(base_text, name)
        cf = parse_struct_fields(cur_text, name)
        assert cf[: len(bf)] == bf, f"prefix broken for {name} in {rel}"
    print("All 20 protected structs (+0B) and 4 prefix-preserved structs OK")


def check_dirs_and_decoupling():
    for rel in CAPPED_DIRS:
        d = ROOT / rel
        if d.exists():
            files = [p for p in d.iterdir() if p.is_file()]
            assert len(files) <= 10, f"{rel} has {len(files)} files (> 10)"
    cfg_dir = ROOT / "cmd/silly-server/configuration/throttle_response"
    forbidden = ("prepare", "privilege", "tls", "quic", "worker")
    for p in cfg_dir.glob("*.goose"):
        for line in p.read_text().splitlines():
            if line.strip().startswith("import "):
                for bad in forbidden:
                    assert bad not in line, f"forbidden import {bad} in {p}: {line}"
    print("Directory caps (<= 10) and decoupled config imports OK")


def main():
    check_c_sizeof()
    check_pure_goose_and_diff()
    check_structs()
    check_dirs_and_decoupling()
    print("throttle_response layout gate passed")


if __name__ == "__main__":
    main()
