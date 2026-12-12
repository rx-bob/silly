#!/usr/bin/env python3
"""Struct layout, directory-entry cap, and file/function line-cap checks."""

import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[4]


def check_client_slot_size():
    out = subprocess.check_output(
        ["clang", "-fsyntax-only", "-Xclang", "-fdump-record-layouts-complete",
         "packages/client/native/client.c"],
        cwd=REPO_ROOT, text=True,
    )
    marker = "0 | struct client_slot\n"
    idx = out.find(marker)
    assert idx >= 0, "struct client_slot not found in clang layout dump"
    end = out.find("\n\n", idx)
    block = out[idx:end]
    assert "[sizeof=140304, align=8]" in block, f"unexpected client_slot layout:\n{block[-200:]}"


def check_dir_caps():
    caps = [
        ("packages/client/native", 10),
        ("cmd/silly-server/configuration", 10),
        ("tests/saul/proxy/upstream-expect", 10),
    ]
    counts = {}
    for rel, limit in caps:
        d = REPO_ROOT / rel
        entries = [p for p in d.iterdir() if not p.name.startswith(".")]
        assert len(entries) <= limit, f"{rel} has {len(entries)} entries > {limit}"
        counts[rel] = len(entries)
    return counts


def check_goose_line_caps():
    files = [
        "packages/client/expect_policy.goose",
        "packages/client/types.goose",
        "packages/client/transport.goose",
        "packages/client/request.goose",
        "packages/client/proxy_types.goose",
        "packages/client/proxy.goose",
        "packages/client/proxy_step.goose",
        "cmd/silly-server/directives.goose",
        "cmd/silly-server/site.goose",
        "cmd/silly-server/configuration/types.goose",
        "cmd/silly-server/configuration/extensions.goose",
        "cmd/silly-server/configuration/scopes.goose",
        "cmd/silly-server/backends/configuration.goose",
        "cmd/silly-server/backends/resources.goose",
        "cmd/silly-server/backends/handler.goose",
        "tests/client/proxy/expect/upstream_expect_test.goose",
        "tests/standalone/backends/expect_policy_test.goose",
        "tests/saul/proxy/upstream-expect/subject.goose",
        "tests/saul/proxy/upstream-expect/replay.goose",
    ]
    max_lines = 0
    for rel in files:
        lines = len((REPO_ROOT / rel).read_text().splitlines())
        assert lines <= 500, f"{rel} has {lines} lines > 500"
        if lines > max_lines:
            max_lines = lines
    return max_lines


def main():
    check_client_slot_size()
    counts = check_dir_caps()
    max_goose = check_goose_line_caps()
    print(
        f"upstream-expect layout.py passed: sizeof(client_slot)=140304 (+0B) "
        f"dirs={counts} max_goose_lines={max_goose}"
    )


if __name__ == "__main__":
    main()
