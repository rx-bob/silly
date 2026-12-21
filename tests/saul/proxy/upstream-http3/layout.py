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

    changed = subprocess.run(
        ["git", "-C", str(repo_dir), "diff", "--name-only", "03f964b"],
        check=True, capture_output=True, text=True,
    ).stdout.splitlines()

    touched_dirs = set()
    for rel in changed:
        p = repo_dir / rel
        if not p.exists() or not p.is_file():
            continue
        touched_dirs.add(p.parent)
        if p.suffix == ".goose" and not rel.startswith("tests/saul/"):
            lines = len(p.read_text().splitlines())
            print(f"{rel}: {lines} lines (limit 500)")
            assert lines <= 500, f"{rel} exceeds 500 lines ({lines})"
        elif p.suffix in (".c", ".h", ".inc") and rel != "packages/client/native/client.c":
            lines = len(p.read_text().splitlines())
            print(f"{rel}: {lines} lines (limit 400)")
            assert lines <= 400, f"{rel} exceeds 400 lines ({lines})"

    for rel_dir in (
        "packages/client/h3",
        "packages/client/native_h3",
        "packages/quic",
        "packages/quic/native",
        "cmd/silly-server/backends",
        "cmd/silly-server/configuration",
        "tests/saul/proxy/upstream-http3",
    ):
        count = sum(1 for p in (repo_dir / rel_dir).iterdir() if not p.name.startswith(".") and p.is_file())
        print(f"{rel_dir}: {count} non-dir entries (limit 10)")
        assert count <= 10, f"{rel_dir} exceeds 10 non-dir entries ({count})"

    print("upstream http3 layout checks passed")


if __name__ == "__main__":
    main()
