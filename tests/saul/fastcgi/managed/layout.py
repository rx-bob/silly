#!/usr/bin/env python3
"""Struct layout, C sizeof, and etiquette gate for fastcgi-managed."""

import os
import re
import subprocess
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
BASE_COMMIT = "a489488219192bdf0ffd6a496809e6ba14f3db4b"
NATIVE_ALLOWLIST = {
    "native/fastcgi_spawn.c",
    "cmd/silly-server/silly-server.build",
    "cmd/silly-server/main.build",
    "cmd/silly-server/cli.build",
}


def run(cmd):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd} failed: {p.stderr}")
    return p.stdout


def check_native_allowlist():
    out = run([
        "git", "diff", "--name-only", BASE_COMMIT, "--",
        "native/", "packages/", "silly.build", "*.c", "*.h", "*.build",
    ]).splitlines()
    disallowed = [p for p in out if p and p not in NATIVE_ALLOWLIST]
    if disallowed:
        raise AssertionError(f"native/build changes outside allowlist:\n" + "\n".join(disallowed))

    spawn_c = os.path.join(ROOT, "native/fastcgi_spawn.c")
    if not os.path.exists(spawn_c):
        raise AssertionError("native/fastcgi_spawn.c missing")
    with open(spawn_c) as f:
        line_count = len(f.read().splitlines())
    if line_count > 250:
        raise AssertionError(f"native/fastcgi_spawn.c exceeds 250 lines ({line_count})")

    with tempfile.TemporaryDirectory() as td:
        obj = os.path.join(td, "fastcgi_spawn.o")
        cc = subprocess.run(
            ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-c", spawn_c, "-o", obj],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        if cc.returncode != 0:
            raise AssertionError(f"native/fastcgi_spawn.c compile failed:\n{cc.stderr}")


def dump_c_struct_size(rel_path, struct_name):
    res = subprocess.run(
        ["clang", "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only", rel_path],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    for section in res.stdout.split("*** Dumping AST Record Layout"):
        if re.search(rf"^\s*0 \| struct {re.escape(struct_name)}\s*$", section, re.M):
            m = re.search(r"\[sizeof=(\d+), align=\d+\]", section)
            if m:
                return int(m.group(1))
    raise AssertionError(f"struct {struct_name} not found in {rel_path}")


def check_c_sizeof():
    client_size = dump_c_struct_size("packages/client/native/client.c", "client_slot")
    if client_size != 140304:
        raise AssertionError(f"client_slot sizeof mismatch: got {client_size}, expected 140304")
    code = """
#include <stdio.h>
#include "native/files.c"
#include "native/compress_codecs.c"
int main(void) {
    printf("files_slot=%zu compress_slot=%zu\\n",
           sizeof(struct files_slot), sizeof(struct compress_slot));
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as td:
        bin_path = os.path.join(td, "sizeof_check")
        cc = subprocess.run(
            ["cc", "-x", "c", "-", "-I", ROOT, "-Inative", "-Wno-unused-function", "-lz", "-o", bin_path],
            input=code,
            text=True,
            capture_output=True,
            cwd=ROOT,
        )
        if cc.returncode != 0:
            raise AssertionError(f"C sizeof compile failed:\n{cc.stderr}")
        out = subprocess.check_output([bin_path], text=True).strip()
    expected = "files_slot=41120 compress_slot=144"
    if out != expected:
        raise AssertionError(f"C sizeof mismatch: got {out}, expected {expected}")


def struct_fields(text, name):
    m = re.search(rf"\bstruct\s+{re.escape(name)}(?:<[^>]+>)?\s*\{{", text)
    if not m:
        return None
    i = m.end()
    depth = 1
    body = []
    while i < len(text) and depth > 0:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                break
        if depth == 1:
            body.append(ch)
        i += 1
    fields = []
    for line in "".join(body).splitlines():
        s = line.strip()
        fm = re.match(r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*:", s)
        if fm:
            fields.append(fm.group(1))
    return fields


def git_show(rev, path):
    return run(["git", "show", f"{rev}:{path}"])


def check_protected_structs():
    protected = [
        ("src/server/core/server_options.goose", "ServerOptions"),
        ("src/server/connection/connection.goose", "Connection"),
        ("src/handlers/context.goose", "Context"),
        ("src/request/forms/request.goose", "Request"),
        ("src/routing/types/route_types.goose", "RoutePlan"),
        ("src/routing/types/route_types.goose", "Router"),
        ("src/http2/session/connection.goose", "H2RequestSlot"),
        ("src/http2/session/connection.goose", "H2OwnerStorage"),
        ("packages/client/proxy_types.goose", "ProxyOptions"),
        ("packages/client/types.goose", "ClientOptions"),
        ("packages/client/request.goose", "RequestOptions"),
        ("src/policy/response_policy_types.goose", "FlatResponsePolicyState"),
        ("src/policy/response_policy_types.goose", "ResponsePolicyEntry"),
        ("src/policy/response_policy_types.goose", "ResponsePolicyState"),
        ("src/streaming/core/stream_driver.goose", "StreamSlot"),
        ("src/runtime/execution/executor_types.goose", "ExecWork"),
        ("src/files/static/static_files_types.goose", "FileMount"),
        ("src/files/static/static_files_types.goose", "StaticTransfer"),
        ("src/streaming/core/stream_contract.goose", "StreamStart"),
    ]
    for path, name in protected:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            raise AssertionError(f"protected struct file missing: {path}")
        old_fields = struct_fields(git_show(BASE_COMMIT, path), name)
        with open(full) as f:
            new_fields = struct_fields(f.read(), name)
        if old_fields is None or new_fields is None:
            raise AssertionError(f"struct {name} not found in {path}")
        if old_fields != new_fields:
            raise AssertionError(f"protected struct {name} in {path} changed: {old_fields} -> {new_fields}")

    probe_path = "src/streaming/core/stream_contract.goose"
    old_probe = struct_fields(git_show(BASE_COMMIT, probe_path), "PrefixIndexProbe")
    with open(os.path.join(ROOT, probe_path)) as f:
        new_probe = struct_fields(f.read(), "PrefixIndexProbe")
    if old_probe is None or new_probe is None:
        raise AssertionError(f"struct PrefixIndexProbe not found in {probe_path}")
    if new_probe[:len(old_probe)] != old_probe:
        raise AssertionError(f"PrefixIndexProbe prefix fields changed: {old_probe} -> {new_probe}")

    prefix_protected = [
        ("cmd/silly-server/config.goose", "Config"),
        ("cmd/silly-server/configuration/types.goose", "HostConfig"),
        ("cmd/silly-server/configuration/types.goose", "PathConfig"),
        ("cmd/silly-server/configuration/types.goose", "Settings"),
    ]
    for path, name in prefix_protected:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            raise AssertionError(f"prefix-protected struct file missing: {path}")
        old_fields = struct_fields(git_show(BASE_COMMIT, path), name)
        with open(full) as f:
            new_fields = struct_fields(f.read(), name)
        if old_fields is None or new_fields is None:
            raise AssertionError(f"struct {name} not found in {path}")
        if new_fields[:len(old_fields)] != old_fields:
            raise AssertionError(
                f"prefix-protected struct {name} in {path} prefix changed: {old_fields} -> {new_fields}"
            )


def check_caps_and_etiquette():
    changed = run(["git", "diff", "--name-only", BASE_COMMIT, "--", "*.goose"]).splitlines()
    for rel in changed:
        full = os.path.join(ROOT, rel)
        if not os.path.exists(full):
            continue
        with open(full) as f:
            lines = f.read().splitlines()
        if len(lines) > 500:
            raise AssertionError(f"{rel} exceeds 500 lines ({len(lines)})")
        for idx, line in enumerate(lines, 1):
            if len(line) > 120:
                raise AssertionError(f"{rel}:{idx} exceeds 120 chars ({len(line)})")

    added = run(["git", "diff", "--diff-filter=A", "--name-only", BASE_COMMIT]).splitlines()
    added_dirs = {
        os.path.dirname(os.path.join(ROOT, rel))
        for rel in added
        if os.path.exists(os.path.join(ROOT, rel))
    }
    for d in sorted(added_dirs):
        rel_d = os.path.relpath(d, ROOT)
        if d == ROOT or not os.path.isdir(d) or rel_d in ("docs", "native") or rel_d.startswith("docs/"):
            continue
        entries = [e for e in os.listdir(d) if not os.path.isdir(os.path.join(d, e))]
        if len(entries) > 10:
            raise AssertionError(f"directory {os.path.relpath(d, ROOT)} exceeds 10 non-dir entries ({len(entries)})")

    diff = run(["git", "diff", "-U0", BASE_COMMIT, "--", "*.goose"])
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            if re.search(r"(^|\s)//", line[1:]):
                raise AssertionError(f"added // comment forbidden in Goose diff: {line}")


def main():
    check_native_allowlist()
    check_c_sizeof()
    check_protected_structs()
    check_caps_and_etiquette()
    print("fastcgi-managed layout check passed")


if __name__ == "__main__":
    main()
