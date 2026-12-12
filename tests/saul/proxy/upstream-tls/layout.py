from pathlib import Path
import re
import subprocess
import sys


def main():
    repo_dir = Path(__file__).resolve().parents[4]
    client_c = repo_dir / "packages/client/native/client.c"
    out = subprocess.run(
        ["clang", "-fsyntax-only", "-Xclang", "-fdump-record-layouts-complete", str(client_c)],
        check=True, capture_output=True, text=True,
    )
    combined = out.stdout + "\n" + out.stderr
    m = re.search(r"0 \| struct client_slot\b.*?\[sizeof=(\d+), align=\d+\]", combined, re.S)
    assert m, "could not find struct client_slot layout in clang output"
    size = int(m.group(1))
    print(f"sizeof(struct client_slot) = {size}")
    assert size == 140304, f"expected sizeof(struct client_slot) == 140304 (+0B growth), got {size}"

    for rel in ("packages/client/native/tls_cache_policy.h", "packages/client/native/tls_session_cache.inc"):
        lines = len((repo_dir / rel).read_text().splitlines())
        print(f"{rel}: {lines} lines")
        assert lines <= 500, f"{rel} exceeds 500 lines ({lines})"

    for rel_dir in ("tests/saul/proxy/upstream-tls", "packages/client/native"):
        count = sum(1 for p in (repo_dir / rel_dir).iterdir() if not p.name.startswith("."))
        print(f"{rel_dir}: {count} entries")
        assert count <= 10, f"{rel_dir} exceeds 10 entries ({count})"

    print("upstream tls layout checks passed")


if __name__ == "__main__":
    main()
