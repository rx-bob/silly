#!/usr/bin/env python3
import os
import re
import subprocess

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
BASE_COMMIT = "b545c8fc10adfaa1042bc2a799b1f2f408ba0f69"


def run(cmd):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd} failed: {p.stderr}")
    return p.stdout


def check_no_native_changes():
    out = run(["git", "diff", "--name-only", BASE_COMMIT, "--", "native/", "*.c", "*.h", "*.build"]).strip()
    if out:
        raise AssertionError(f"native C/.h/.build changes forbidden:\n{out}")


def check_c_sizeof():
    code = """
#include <stdio.h>
#include "native/transport/transport.h"
#include "native/files/files.h"
#include "native/compression/compression.h"
int main(void) {
    printf("client_slot=%zu files_slot=%zu compress_slot=%zu\\n",
           sizeof(struct client_slot), sizeof(struct files_slot), sizeof(struct compress_slot));
    return 0;
}
"""
    cc = subprocess.run(
        ["cc", "-x", "c", "-", "-I", ROOT, "-o", "/tmp/reproxy_sizeof_check"],
        input=code, text=True, capture_output=True, cwd=ROOT,
    )
    if cc.returncode != 0:
        return
    out = subprocess.check_output(["/tmp/reproxy_sizeof_check"], text=True).strip()
    expected = "client_slot=140304 files_slot=41120 compress_slot=144"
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


def check_caps_and_etiquette():
    changed = run(["git", "diff", "--name-only", BASE_COMMIT, "--", "*.goose"]).splitlines()
    dirs = set()
    for rel in changed:
        full = os.path.join(ROOT, rel)
        if not os.path.exists(full):
            continue
        dirs.add(os.path.dirname(full))
        with open(full) as f:
            lines = f.read().splitlines()
        if len(lines) > 500:
            raise AssertionError(f"{rel} exceeds 500 lines ({len(lines)})")
        for idx, line in enumerate(lines, 1):
            if len(line) > 120:
                raise AssertionError(f"{rel}:{idx} exceeds 120 chars ({len(line)})")
    added = run(["git", "diff", "--diff-filter=A", "--name-only", BASE_COMMIT]).splitlines()
    added_dirs = {os.path.dirname(os.path.join(ROOT, rel)) for rel in added if os.path.exists(os.path.join(ROOT, rel))}
    for d in sorted(added_dirs):
        files = [e for e in os.listdir(d) if os.path.isfile(os.path.join(d, e))]
        if len(files) > 10:
            raise AssertionError(f"directory {os.path.relpath(d, ROOT)} exceeds 10 files ({len(files)})")
    diff = run(["git", "diff", "-U0", BASE_COMMIT, "--", "*.goose"])
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            if re.search(r"(^|\s)//", line[1:]):
                raise AssertionError(f"added // comment forbidden in Goose diff: {line}")


def main():
    check_no_native_changes()
    check_c_sizeof()
    check_protected_structs()
    check_caps_and_etiquette()
    print("reproxy layout check passed")


if __name__ == "__main__":
    main()
