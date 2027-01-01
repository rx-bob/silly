#!/usr/bin/env python3
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "8d411cb403966ab3f48dbd0b1c94582c51ba16ef"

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
    "src/policy/dos_detector",
    "cmd/silly-server/configuration",
    "cmd/silly-server/configuration/directives",
    "cmd/silly-server/configuration/dos_detector",
    "tests/policy/dos_detector",
    "tests/standalone/dos_detector",
    "laws/policy/dos_detector",
    "proofs/policy/dos_detector",
    "tests/saul/policy/dos_detector",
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


def check_c_structs():
    client_sz = dump_c_struct_size("packages/client/native/client.c", "client_slot")
    files_sz = dump_c_struct_size("native/files.c", "files_slot")
    compress_sz = dump_c_struct_size("native/compress_codecs.c", "compress_slot")
    assert client_sz == 140304, f"client_slot={client_sz}"
    assert files_sz == 41120, f"files_slot={files_sz}"
    assert compress_sz == 144, f"compress_slot={compress_sz}"
    print(f"C struct sizes OK: client_slot={client_sz} files_slot={files_sz} compress_slot={compress_sz}")


def check_no_native_changes():
    out = run(["git", "diff", "--name-only", BASE_COMMIT]).stdout.splitlines()
    untracked = run(["git", "ls-files", "--others", "--exclude-standard"]).stdout.splitlines()
    changed = sorted(set(out + untracked))
    bad = [
        f
        for f in changed
        if f.endswith((".c", ".h", ".build"))
        or f.startswith(("native/", "packages/"))
        or f == "cmd/silly-server/configuration/prepare_settings.goose"
    ]
    assert not bad, f"native/.c/.h/.build/packages/prepare_settings files modified: {bad}"
    print("Native C/.h/.build/packages/prepare_settings changes: 0")
    return changed


def check_goose_structs():
    for name, rel in PROTECTED_STRUCTS.items():
        base_text = run(["git", "show", f"{BASE_COMMIT}:{rel}"]).stdout
        cur_text = (ROOT / rel).read_text()
        bf = parse_struct_fields(base_text, name)
        cf = parse_struct_fields(cur_text, name)
        assert bf == cf, f"protected struct {name} changed: base={bf} cur={cf}"
    print(f"Protected Goose structs (+0 fields): {len(PROTECTED_STRUCTS)} checked")

    for name, rel in PREFIX_PRESERVED_STRUCTS.items():
        base_text = run(["git", "show", f"{BASE_COMMIT}:{rel}"]).stdout
        cur_text = (ROOT / rel).read_text()
        bf = parse_struct_fields(base_text, name)
        cf = parse_struct_fields(cur_text, name)
        assert cf[: len(bf)] == bf, f"prefix-preserved struct {name} broke prefix"
    print(f"Prefix-preserved structs OK: {len(PREFIX_PRESERVED_STRUCTS)} checked")


def check_imports():
    cfg_dir = ROOT / "cmd" / "silly-server" / "configuration" / "dos_detector"
    for p in sorted(cfg_dir.glob("*.goose")):
        text = p.read_text()
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("import "):
                for forbidden in ("prepare", "privilege", "tls", "quic"):
                    assert forbidden not in s, f"forbidden import {forbidden} in {p.name}: {s}"
    print("Config dos_detector imports OK (0 prepare/privilege/tls/quic)")


def check_caps_and_comments(changed):
    for rel in changed:
        p = ROOT / rel
        if not p.exists():
            continue
        if rel.endswith(".goose"):
            text_lines = p.read_text().splitlines()
            assert len(text_lines) <= 500, f"{rel} has {len(text_lines)} lines (> 500)"
            for i, line in enumerate(text_lines, 1):
                assert len(line) <= 120, f"{rel}:{i} has {len(line)} chars (> 120)"
    diff_out = run(["git", "diff", "-U0", BASE_COMMIT, "--", "*.goose"]).stdout
    for line in diff_out.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            s = line[1:].lstrip()
            assert not s.startswith("//"), f"added comment in Goose diff: {line}"
    for rel in CAPPED_DIRS:
        d = ROOT / rel
        if not d.exists():
            continue
        non_dirs = [x for x in d.iterdir() if not x.is_dir() and not x.name.startswith(".")]
        assert len(non_dirs) <= 10, f"dir {rel} has {len(non_dirs)} files (> 10)"
    laws_http = ROOT / "laws" / "http"
    entries = [x for x in laws_http.iterdir() if not x.name.startswith(".")]
    assert len(entries) <= 10, f"laws/http has {len(entries)} entries (> 10)"
    print(f"Line/dir/comment caps OK; laws/http={len(entries)}/10")


def main():
    check_c_structs()
    changed = check_no_native_changes()
    check_goose_structs()
    check_imports()
    check_caps_and_comments(changed)
    print("dos_detector layout gate passed")


if __name__ == "__main__":
    main()
