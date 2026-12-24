#!/usr/bin/env python3
"""Struct layout, zero-field-growth, and etiquette cap gates for Rank 51 Sidecars."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
BASE_COMMIT = "d330457"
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
}

PREFIX_PRESERVED_STRUCTS = {
    "EncodingPreference": "src/http/core/accept_encoding.goose",
    "EncodingWeights": "src/http/core/accept_encoding.goose",
    "FileMetadata": "src/files/core/file_metadata.goose",
    "StaticLookupOptions": "src/files/static/static_lookup.goose",
    "StaticFileInfo": "src/files/static/static_lookup.goose",
    "FileMount": "src/files/static/static_files_types.goose",
    "StaticTransfer": "src/files/static/static_files_types.goose",
    "StaticFileOptions": "src/files/static/static_file_response.goose",
    "PrefixIndexProbe": "src/streaming/core/stream_contract.goose",
    "StreamStart": "src/streaming/core/stream_contract.goose",
}

CAPPED_DIRS = [
    "src/files/static",
    "cmd/silly-server/configuration",
    "tests/saul/files/sidecars",
]


def check_client_slot_size() -> None:
    res = subprocess.run(
        [
            "clang",
            "-Xclang",
            "-fdump-record-layouts-complete",
            "-fsyntax-only",
            "packages/client/native/client.c",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    size = None
    for section in res.stdout.split("*** Dumping AST Record Layout"):
        if re.search(r"^\s*0 \| struct client_slot\s*$", section, re.M):
            m = re.search(r"\[sizeof=(\d+), align=\d+\]", section)
            if m:
                size = int(m.group(1))
                break
    assert size == EXPECTED_CLIENT_SLOT_SIZE, (
        f"sizeof(struct client_slot) == {size}, expected {EXPECTED_CLIENT_SLOT_SIZE}"
    )
    print(f"struct client_slot: sizeof={size} (+0B)")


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


def check_zero_new_fields() -> None:
    for struct_name, rel_path in PROTECTED_STRUCTS.items():
        base_src = subprocess.run(
            ["git", "show", f"{BASE_COMMIT}:{rel_path}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        cand_src = (ROOT / rel_path).read_text()
        base_fields = extract_struct_fields(base_src, struct_name)
        cand_fields = extract_struct_fields(cand_src, struct_name)
        added = [f for f in cand_fields if f not in base_fields]
        print(f"{struct_name}: base={len(base_fields)} cand={len(cand_fields)} added={added}")
        assert not added, f"{struct_name} in {rel_path} added fields: {added}"


def check_prefix_preserved() -> None:
    for struct_name, rel_path in PREFIX_PRESERVED_STRUCTS.items():
        base_src = subprocess.run(
            ["git", "show", f"{BASE_COMMIT}:{rel_path}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        cand_src = (ROOT / rel_path).read_text()
        base_fields = extract_struct_fields(base_src, struct_name)
        cand_fields = extract_struct_fields(cand_src, struct_name)
        assert cand_fields[: len(base_fields)] == base_fields, (
            f"{struct_name} in {rel_path} did not preserve prefix order: "
            f"base={base_fields}, cand_prefix={cand_fields[:len(base_fields)]}"
        )
        print(f"{struct_name}: prefix preserved ({len(base_fields)} -> {len(cand_fields)} fields)")


def check_etiquette_caps() -> None:
    res = subprocess.run(
        ["git", "diff", "--name-status", BASE_COMMIT],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status, rel = parts[0], parts[-1]
        if status.startswith("A"):
            assert not rel.endswith(".build"), f"new .build file forbidden: {rel}"
            if rel.startswith(("native/", "packages/")) and rel.endswith((".c", ".h")) and rel != "native/compress_codecs.c":
                raise AssertionError(f"new production C/H file forbidden: {rel}")
        p = ROOT / rel
        if p.is_file() and rel.endswith(".goose"):
            lines = len(p.read_text().splitlines())
            cap = 500 if status.startswith("A") else 600
            assert lines <= cap, f"{rel} has {lines} lines (cap {cap})"
    for d in CAPPED_DIRS:
        p = ROOT / d
        if p.is_dir():
            count = sum(1 for x in p.iterdir() if x.is_file())
            assert count <= 10, f"{d} has {count} files (cap 10)"
            print(f"dir {d}: {count}/10 files")


def main() -> None:
    check_client_slot_size()
    check_zero_new_fields()
    check_prefix_preserved()
    check_etiquette_caps()
    print("sidecars layout and etiquette gates passed")


if __name__ == "__main__":
    main()
