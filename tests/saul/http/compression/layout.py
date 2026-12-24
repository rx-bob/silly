#!/usr/bin/env python3
"""Struct layout, zero-field-growth, and etiquette cap gates for Rank 52 Compression."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "5fc62cd"
EXPECTED_CLIENT_SLOT_SIZE = 140304

PROTECTED_STRUCTS = {
    "ServerOptions": "src/server/core/server_options.goose",
    "Connection": "src/server/connection/connection.goose",
    "Context": "src/handlers/context.goose",
    "Request": "src/request/forms/request.goose",
    "RoutePlan": "src/routing/types/route_types.goose",
    "H2RequestSlot": "src/http2/session/connection.goose",
    "ProxyOptions": "packages/client/proxy_types.goose",
    "ClientOptions": "packages/client/types.goose",
    "RequestOptions": "packages/client/request.goose",
    "FlatResponsePolicyState": "src/policy/response_policy_types.goose",
}

PREFIX_PRESERVED_STRUCTS = {
    "ResponsePolicyEntry": "src/policy/response_policy_types.goose",
    "StreamMetadata": "src/streaming/metadata/stream_metadata_types.goose",
    "StreamSlot": "src/streaming/core/stream_driver.goose",
    "Config": "cmd/silly-server/config.goose",
    "HostConfig": "cmd/silly-server/configuration/types.goose",
    "PathConfig": "cmd/silly-server/configuration/types.goose",
    "Settings": "cmd/silly-server/configuration/types.goose",
}

CAPPED_DIRS = [
    "laws/http",
    "src/files/mime",
    "src/policy",
    "src/policy/compression",
    "cmd/silly-server/backends",
    "cmd/silly-server/configuration",
    "cmd/silly-server/configuration/compression",
    "tests/saul/http/compression",
]


def dump_c_struct_size(rel_path: str, struct_name: str, src_override: str | None = None) -> int:
    if src_override is None:
        res = subprocess.run(
            [
                "clang",
                "-Xclang",
                "-fdump-record-layouts-complete",
                "-fsyntax-only",
                rel_path,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
    else:
        res = subprocess.run(
            [
                "clang",
                "-x",
                "c",
                "-I",
                str(ROOT / Path(rel_path).parent),
                "-Xclang",
                "-fdump-record-layouts-complete",
                "-fsyntax-only",
                "-",
            ],
            cwd=ROOT,
            input=src_override,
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


def check_c_struct_sizes() -> None:
    client_size = dump_c_struct_size("packages/client/native/client.c", "client_slot")
    assert client_size == EXPECTED_CLIENT_SLOT_SIZE, (
        f"sizeof(struct client_slot) == {client_size}, expected {EXPECTED_CLIENT_SLOT_SIZE}"
    )
    print(f"struct client_slot: sizeof={client_size} (+0B)")

    base_files_src = subprocess.run(
        ["git", "show", f"{BASE_COMMIT}:native/files.c"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    base_files_size = dump_c_struct_size("native/files.c", "files_slot", src_override=base_files_src)
    cur_files_size = dump_c_struct_size("native/files.c", "files_slot")
    assert cur_files_size == base_files_size, (
        f"sizeof(struct files_slot) changed: {base_files_size} -> {cur_files_size}"
    )
    print(f"struct files_slot: sizeof={cur_files_size} (+0B)")


def extract_struct_fields(source: str, struct_name: str) -> list[str]:
    m = re.search(
        rf"(?:pub\s+|root\s+)?struct\s+{re.escape(struct_name)}\b[^{{]*\{{",
        source,
    )
    assert m is not None, f"struct {struct_name} not found"
    start = m.end()
    depth = 1
    i = start
    while i < len(source) and depth > 0:
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
        i += 1
    body = source[start : i - 1]
    fields = []
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if ":" in stripped:
            fields.append(stripped.split(":", 1)[0].strip())
    return fields


def check_zero_new_fields() -> None:
    for struct_name, rel_path in PROTECTED_STRUCTS.items():
        base_src = subprocess.run(
            ["git", "show", f"{BASE_COMMIT}:{rel_path}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        cur_src = (ROOT / rel_path).read_text()
        base_fields = extract_struct_fields(base_src, struct_name)
        cur_fields = extract_struct_fields(cur_src, struct_name)
        assert cur_fields == base_fields, (
            f"{struct_name} fields changed:\n  base={base_fields}\n  cur ={cur_fields}"
        )
        print(f"{struct_name}: {len(cur_fields)} fields (+0)")


def check_prefix_preserved() -> None:
    for struct_name, rel_path in PREFIX_PRESERVED_STRUCTS.items():
        base_src = subprocess.run(
            ["git", "show", f"{BASE_COMMIT}:{rel_path}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        cur_src = (ROOT / rel_path).read_text()
        base_fields = extract_struct_fields(base_src, struct_name)
        cur_fields = extract_struct_fields(cur_src, struct_name)
        assert cur_fields[: len(base_fields)] == base_fields, (
            f"{struct_name} prefix order changed:\n  base={base_fields}\n  cur ={cur_fields}"
        )
        print(f"{struct_name}: prefix {len(base_fields)} fields preserved (total={len(cur_fields)})")


def check_etiquette_caps() -> None:
    # 0 new .build files
    build_diff = subprocess.run(
        ["git", "diff", "--name-status", BASE_COMMIT, "--", "*.build"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    new_builds = [line for line in build_diff.splitlines() if line.startswith("A\t")]
    assert not new_builds, f"new .build files not allowed: {new_builds}"
    print("build files: 0 new .build files")

    # Only native/compress_codecs.c allowlisted as new production C file (<= 400 lines)
    c_diff = subprocess.run(
        ["git", "diff", "--name-status", BASE_COMMIT, "--", "*.c"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    new_c = [
        line.split("\t", 1)[1]
        for line in c_diff.splitlines()
        if line.startswith("A\t") and not line.split("\t", 1)[1].startswith("tests/")
    ]
    assert set(new_c).issubset({"native/compress_codecs.c"}), f"unexpected new C files: {new_c}"
    if "native/compress_codecs.c" in new_c:
        lines = len((ROOT / "native/compress_codecs.c").read_text().splitlines())
        assert lines <= 400, f"native/compress_codecs.c has {lines} lines (cap 400)"
        print(f"native/compress_codecs.c: {lines} lines (<= 400)")

    # Zero native C changes since base commit 837365a
    codecs_diff = subprocess.run(
        ["git", "diff", "837365a", "--", "native/compress_codecs.c"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert not codecs_diff, "native/compress_codecs.c must have 0 changes for compression hints"
    print("native/compress_codecs.c diff since 837365a: 0 lines")

    # Per-file Goose LOC caps (<= 500 lines per new .goose file, <= 600 lines per modified .goose file)
    numstat = subprocess.run(
        ["git", "diff", "--numstat", BASE_COMMIT, "--", "src/*.goose", "cmd/*.goose"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    for line in numstat.splitlines():
        if not line.strip():
            continue
        added, deleted, path = line.split("\t", 2)
        a = int(added) if added != "-" else 0
        d = int(deleted) if deleted != "-" else 0
        status = subprocess.run(
            ["git", "diff", "--name-status", BASE_COMMIT, "--", path],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        if status.startswith("A\t"):
            assert a <= 500, f"new Goose file {path} has {a} lines (cap 500)"
        else:
            assert (a + d) <= 600, f"modified Goose file {path} has {a + d} changed lines (cap 600)"
    print("Goose per-file LOC caps: OK (<= 500 new, <= 600 modified)")

    # <= 10 files per directory
    for rel_dir in CAPPED_DIRS:
        d = ROOT / rel_dir
        if not d.exists():
            continue
        files = [p for p in d.iterdir() if p.is_file()]
        assert len(files) <= 10, f"{rel_dir} has {len(files)} files (cap 10)"
        print(f"{rel_dir}: {len(files)} files (<= 10)")


def main() -> None:
    check_c_struct_sizes()
    check_zero_new_fields()
    check_prefix_preserved()
    check_etiquette_caps()
    print("layout.py passed")


if __name__ == "__main__":
    main()
