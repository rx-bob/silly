#!/usr/bin/env python3
"""Struct layout, zero-field-growth, and etiquette cap gates for Compressed-Only & Gunzip."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "2a757c7"
EXPECTED_CLIENT_SLOT_SIZE = 140304
EXPECTED_FILES_SLOT_SIZE = 41120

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
    "StaticFileInfo": "src/files/static/static_lookup.goose",
    "Settings": "cmd/silly-server/configuration/types.goose",
    "ActionConfig": "cmd/silly-server/configuration/types.goose",
    "FileTransfer": "src/files/transfer/file_transfer_types.goose",
    "FileMount": "src/files/static/static_files_types.goose",
    "StaticTransfer": "src/files/static/static_files_types.goose",
    "StreamMetadata": "src/streaming/metadata/stream_metadata_types.goose",
    "StreamSlot": "src/streaming/core/stream_driver.goose",
    "PrefixIndexProbe": "src/streaming/core/stream_contract.goose",
}

CAPPED_DIRS = [
    "src/files/static",
    "src/files/transfer",
    "cmd/silly-server/configuration",
    "laws/files",
    "proofs/files",
    "tests/saul/files",
    "tests/saul/files/gunzip",
]


def dump_c_struct_size(rel_path: str, struct_name: str, src_override: str | None = None) -> int:
    if src_override is None:
        res = subprocess.run(
            ["clang", "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only", rel_path],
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
    assert client_size == EXPECTED_CLIENT_SLOT_SIZE, f"client_slot={client_size}"
    print(f"struct client_slot: sizeof={client_size} (+0B)")

    files_size = dump_c_struct_size("native/files.c", "files_slot")
    assert files_size == EXPECTED_FILES_SLOT_SIZE, f"files_slot={files_size}"
    print(f"struct files_slot: sizeof={files_size} (+0B)")

    base_cc = subprocess.run(
        ["git", "show", f"{BASE_COMMIT}:native/compress_codecs.c"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    base_cc_size = dump_c_struct_size("native/compress_codecs.c", "compress_slot", src_override=base_cc)
    cur_cc_size = dump_c_struct_size("native/compress_codecs.c", "compress_slot")
    assert cur_cc_size == base_cc_size, f"compress_slot changed: {base_cc_size} -> {cur_cc_size}"
    print(f"struct compress_slot: sizeof={cur_cc_size} (+0B)")


def extract_struct_fields(source: str, struct_name: str) -> list[str]:
    m = re.search(rf"(?:pub\s+|root\s+)?struct\s+{re.escape(struct_name)}\b[^{{]*\{{", source)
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


def check_goose_structs() -> None:
    for name, rel in PROTECTED_STRUCTS.items():
        base_src = subprocess.run(
            ["git", "show", f"{BASE_COMMIT}:{rel}"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout
        cand_src = (ROOT / rel).read_text()
        bf = extract_struct_fields(base_src, name)
        cf = extract_struct_fields(cand_src, name)
        assert bf == cf, f"{name} changed: {bf} -> {cf}"
    print(f"protected structs ({len(PROTECTED_STRUCTS)}): +0 fields")

    for name, rel in PREFIX_PRESERVED_STRUCTS.items():
        base_src = subprocess.run(
            ["git", "show", f"{BASE_COMMIT}:{rel}"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout
        cand_src = (ROOT / rel).read_text()
        bf = extract_struct_fields(base_src, name)
        cf = extract_struct_fields(cand_src, name)
        assert cf[: len(bf)] == bf, f"{name} prefix broken: {bf} vs {cf[:len(bf)]}"
    print(f"prefix-preserved structs ({len(PREFIX_PRESERVED_STRUCTS)}): ok")


def check_caps() -> None:
    diff = subprocess.run(
        ["git", "diff", "--name-status", BASE_COMMIT],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    for line in diff.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        status, rel = parts[0], parts[-1]
        if status.startswith("A"):
            assert not rel.endswith((".c", ".h", ".build")), f"forbidden new native/build file: {rel}"
            lines = len((ROOT / rel).read_text().splitlines())
            assert lines <= 500, f"new file {rel} has {lines} lines (> 500)"
        elif status.startswith("M") and rel.endswith((".goose", ".c", ".h")):
            if rel in ("native/files.c",):
                continue
            lines = len((ROOT / rel).read_text().splitlines())
            assert lines <= 600, f"modified file {rel} has {lines} lines (> 600)"

    for d in CAPPED_DIRS:
        p = ROOT / d
        if p.exists():
            entries = [e for e in p.iterdir() if e.is_file() and not e.name.startswith(".")]
            assert len(entries) <= 10, f"dir {d} has {len(entries)} files (> 10)"
    print("caps and 0 new .c/.h/.build files: ok")


def main() -> None:
    check_c_struct_sizes()
    check_goose_structs()
    check_caps()
    print("gunzip layout verification passed")


if __name__ == "__main__":
    main()
