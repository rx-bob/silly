#!/usr/bin/env python3
"""Exercise local installer lifecycle with distinguishable fake release images."""
from __future__ import annotations

import hashlib
import os
import pathlib
import shutil
import subprocess
import tempfile
import threading
import time

REPO = pathlib.Path(__file__).resolve().parents[3]
INSTALLER = REPO / "scripts/distribution/install.sh"


def run(args, *, cwd=None, ok=True):
    result = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    if ok and result.returncode:
        raise AssertionError(f"command failed: {args}\n{result.stdout}\n{result.stderr}")
    if not ok and result.returncode == 0:
        raise AssertionError(f"command unexpectedly succeeded: {args}")
    return result


def make_release(root: pathlib.Path, version: str, marker: str, *, runnable=True):
    release = root / f"archive {version} {marker}"
    release.mkdir(parents=True)
    binary = release / "silly-server"
    source = release / "fixture.c"
    source.write_text(f'''#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {{
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {{
        puts("Silly server"); puts("Release: {version} (revision-{marker})"); return 0;
    }}
    if (argc > 1 && strcmp(argv[1], "--argv0") == 0) {{ puts(argv[0]); return 0; }}
    return 0;
}}
''')
    if runnable:
        result = subprocess.run([os.environ.get("CC", "cc"), str(source), "-o", str(binary)],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            raise AssertionError(f"fixture compiler failed: {result.stdout}\n{result.stderr}")
    else:
        binary.write_text("not a native executable\n")
        binary.chmod(0o755)
    source.unlink()
    return release


def install(release: pathlib.Path, prefix: pathlib.Path, *, ok=True):
    return run(["sh", str(release / "install.sh"), "--prefix", str(prefix)],
               cwd=release.parent, ok=ok)


def main():
    with tempfile.TemporaryDirectory(prefix="silly install lifecycle ") as td:
        base = pathlib.Path(td)
        prefixes = base / "prefix with spaces"
        old = make_release(base, "1.0.0", "old")
        new = make_release(base, "1.1.0", "new")
        old_installer = old / "install.sh"
        new_installer = new / "install.sh"
        shutil.copy2(INSTALLER, old_installer)
        shutil.copy2(INSTALLER, new_installer)
        old_installer.chmod(0o755)
        new_installer.chmod(0o755)

        install(old, prefixes)
        entry = prefixes / "bin/silly-server"
        assert entry.is_symlink()
        assert os.readlink(entry) == "../libexec/silly-server/1.0.0/silly-server"
        outside = base / "elsewhere"
        outside.mkdir()
        assert run([str(entry), "--argv0"], cwd=outside).stdout.strip() == str(entry)
        first = hashlib.sha256((prefixes / "libexec/silly-server/1.0.0/silly-server").read_bytes()).hexdigest()
        install(old, prefixes)
        assert hashlib.sha256((prefixes / "libexec/silly-server/1.0.0/silly-server").read_bytes()).hexdigest() == first

        site = base / "site data"
        site.mkdir()
        (site / "silly.conf").write_text("operator config")
        (prefixes / "bin/operator-tool").write_text("keep")
        install(new, prefixes)
        assert run([str(entry), "--version"]).stdout.find("Release: 1.1.0") >= 0
        assert (prefixes / "libexec/silly-server/1.0.0/silly-server").exists()
        install(old, prefixes)  # explicit rollback from retained trusted archive
        assert run([str(entry), "--version"]).stdout.find("Release: 1.0.0") >= 0

        invalid = make_release(base, "2.0.0", "bad", runnable=False)
        shutil.copy2(INSTALLER, invalid / "install.sh")
        install(invalid, prefixes, ok=False)
        assert run([str(entry), "--version"]).stdout.find("Release: 1.0.0") >= 0

        # Same release ID with changed bytes is refused without changing selection.
        changed = make_release(base, "1.0.0", "changed")
        shutil.copy2(INSTALLER, changed / "install.sh")
        install(changed, prefixes, ok=False)
        assert run([str(entry), "--version"]).stdout.find("Release: 1.0.0") >= 0

        # Competing installs serialize or refuse; either outcome leaves one whole image.
        releases = [make_release(base, "3.0.0", "three"), make_release(base, "4.0.0", "four")]
        for release in releases:
            shutil.copy2(INSTALLER, release / "install.sh")
        barrier = threading.Barrier(2)
        outcomes = []
        def compete(release):
            barrier.wait()
            outcomes.append(subprocess.run(["sh", str(release / "install.sh"), "--prefix", str(prefixes)],
                                           cwd=release, stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode)
        threads = [threading.Thread(target=compete, args=(release,)) for release in releases]
        for thread in threads: thread.start()
        for thread in threads: thread.join()
        assert any(code == 0 for code in outcomes), outcomes
        selected = run([str(entry), "--version"]).stdout
        assert ("Release: 3.0.0" in selected) ^ ("Release: 4.0.0" in selected), selected

        # A foreign regular file or symlink is never replaced or removed.
        foreign_prefix = base / "foreign"
        (foreign_prefix / "bin").mkdir(parents=True)
        foreign_entry = foreign_prefix / "bin/silly-server"
        foreign_entry.write_text("foreign")
        install(old, foreign_prefix, ok=False)
        assert foreign_entry.read_text() == "foreign"
        foreign_link_prefix = base / "foreign link"
        (foreign_link_prefix / "bin").mkdir(parents=True)
        os.symlink("operator-tool", foreign_link_prefix / "bin/silly-server")
        install(old, foreign_link_prefix, ok=False)
        assert os.readlink(foreign_link_prefix / "bin/silly-server") == "operator-tool"

        # Uninstall removes only verified package files and the owned launch link.
        run(["sh", str(old / "install.sh"), "--uninstall", "--prefix", str(prefixes)])
        assert not entry.exists() and not entry.is_symlink()
        assert (prefixes / "bin/operator-tool").read_text() == "keep"
        assert (site / "silly.conf").read_text() == "operator config"
        assert not (prefixes / "libexec/silly-server").exists()
        print("installer lifecycle: PASS")


if __name__ == "__main__":
    main()
