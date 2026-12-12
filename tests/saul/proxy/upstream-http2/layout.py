from pathlib import Path
import re
import subprocess


def main() -> None:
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

    for rel, limit in (
        ("packages/client/native_h2/h2_session.h", 400),
        ("packages/client/native_h2/h2_session.inc", 400),
        ("packages/client/http2_policy.goose", 500),
        ("packages/client/response.goose", 500),
        ("cmd/silly-server/backends/http2_policy.goose", 500),
    ):
        lines = len((repo_dir / rel).read_text().splitlines())
        print(f"{rel}: {lines} lines (limit {limit})")
        assert lines <= limit, f"{rel} exceeds {limit} lines ({lines})"

    for rel_dir in (
        "packages/client/native",
        "cmd/silly-server/configuration",
        "tests/saul/proxy/upstream-http2",
    ):
        count = sum(1 for p in (repo_dir / rel_dir).iterdir() if not p.name.startswith("."))
        print(f"{rel_dir}: {count} entries")
        assert count <= 10, f"{rel_dir} exceeds 10 entries ({count})"

    print("upstream http2 layout checks passed")


if __name__ == "__main__":
    main()
