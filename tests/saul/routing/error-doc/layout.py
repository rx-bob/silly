#!/usr/bin/env python3
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
BASE_COMMIT = "8c450f8249b62b1c6e8c1d2739cf7801684536f6"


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
        ["cc", "-x", "c", "-", "-I", ROOT, "-o", "/tmp/ed_sizeof_check"],
        input=code, text=True, capture_output=True, cwd=ROOT,
    )
    if cc.returncode != 0:
        return
    out = subprocess.check_output(["/tmp/ed_sizeof_check"], text=True).strip()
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
        ("src/http2/session/requests.goose", "H2RequestSlot"),
        ("src/http2/session/connection.goose", "H2OwnerStorage"),
        ("src/policy/response_policy_types.goose", "FlatResponsePolicyState"),
        ("src/policy/response_policy_types.goose", "ResponsePolicyEntry"),
        ("src/policy/response_policy_types.goose", "ResponsePolicyState"),
        ("src/streaming/core/stream_driver.goose", "StreamSlot"),
        ("src/runtime/execution/executor_types.goose", "ExecWork"),
        ("packages/client/src/proxy/proxy_types.goose", "ProxyOptions"),
        ("packages/client/src/client/client_types.goose", "ClientOptions"),
        ("packages/client/src/client/request_types.goose", "RequestOptions"),
    ]
    for path, name in protected:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        base_f = struct_fields(git_show(BASE_COMMIT, path), name)
        with open(full) as f:
            cur_f = struct_fields(f.read(), name)
        if base_f != cur_f:
            raise AssertionError(f"protected struct {name} changed: {base_f} != {cur_f}")


def check_line_and_dir_caps():
    changed = run(["git", "diff", "--name-only", BASE_COMMIT, "--", "*.goose"]).splitlines()
    for rel in changed:
        full = os.path.join(ROOT, rel)
        if os.path.exists(full):
            with open(full) as f:
                n = sum(1 for _ in f)
            if n > 500:
                raise AssertionError(f"{rel} exceeds 500 lines ({n})")
    capped = [
        "laws/http",
        "src/policy",
        "src/routing/error_doc",
        "cmd/silly-server/configuration",
        "cmd/silly-server/configuration/error_doc",
        "tests/standalone",
        "tests/routing/error_doc",
        "tests/saul/routing/error-doc",
    ]
    for d in capped:
        full = os.path.join(ROOT, d)
        if not os.path.isdir(full):
            continue
        files = [x for x in os.listdir(full) if os.path.isfile(os.path.join(full, x))]
        if len(files) > 10:
            raise AssertionError(f"{d} exceeds 10 non-dir files ({len(files)})")


def check_no_added_comments():
    diff = run(["git", "diff", "-U0", BASE_COMMIT, "--", "*.goose"])
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            if re.match(r"^\+\s*//", line):
                raise AssertionError(f"added comment forbidden: {line}")


def main():
    check_no_native_changes()
    check_c_sizeof()
    check_protected_structs()
    check_line_and_dir_caps()
    check_no_added_comments()
    print("error-doc layout gate passed")


if __name__ == "__main__":
    main()
