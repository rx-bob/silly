import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time


def entry(now, material_bytes=96, name=None, start=None, finish=None):
    return (
        f"- name: {name or secrets.token_hex(16)}\n"
        "  cipher: aes-256-cbc\n"
        "  hash: sha256\n"
        f"  key: {secrets.token_hex(material_bytes)}\n"
        f"  not_before: {start if start is not None else now - 1000}\n"
        f"  not_after: {finish if finish is not None else now + 60000}\n"
    )


def check(binary, path, valid):
    result = subprocess.run([binary, str(path)], capture_output=True, timeout=5)
    assert result.returncode == (0 if valid else 1)
    assert not result.stdout and not result.stderr


def main():
    binary = str(Path(sys.argv[1]).resolve())
    now = time.time_ns() // 1000000
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        path = root / "private.yaml"

        def write(content, mode=0o600, valid=False):
            path.write_text(content, encoding="ascii")
            path.chmod(mode)
            check(binary, path, valid)

        for size in (64, 96):
            write(entry(now, size), valid=True)
        name = secrets.token_hex(16)
        write(entry(now, name=name) + entry(now, name=name, start=now - 500))
        write(entry(now) + entry(now))
        write(entry(now, start=now - 60000, finish=now - 5000))
        write(entry(now, start=now // 1000 - 10, finish=now // 1000 + 10))
        write(entry(now, start=now + 5000, finish=now + 10000))
        write(entry(now, finish=9223372036854775807))
        write(entry(now, material_bytes=16))
        write(entry(now).replace("sha256", "!env HASH"))
        write(entry(now).replace("sha256", "sha1"))
        write(entry(now) + "  hash: sha256\n")
        write(entry(now) + "  include: another.yaml\n")
        write("".join(entry(now, start=now - 1000 + index) for index in range(9)))
        write(" " * 16385)
        write(entry(now), mode=0o644)
        write(entry(now), valid=True)
        alias = root / "alias.yaml"
        alias.symlink_to(path)
        check(binary, alias, False)
        check(binary, root, False)
        check(binary, root / "missing.yaml", False)
        fifo = root / "pipe"
        os.mkfifo(fifo)
        check(binary, fifo, False)
        write(entry(now, start=now - 1000) + entry(now, start=now - 500), valid=True)
    print("private ticket-file preflight passed")


if __name__ == "__main__":
    main()
