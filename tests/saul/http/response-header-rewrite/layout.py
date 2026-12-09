"""Measure amplified Goose records with the C compiler on base and candidate."""
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]
PROBE = """import quill from "./vendors/quill";
import silly from ".";
fn main() {
    let connection = default<silly::Connection>();
    var owner = silly::H2OwnerStorage {};
    let slot = default<silly::H2RequestSlot>();
    let stream = default<silly::StreamSlot<silly::NoStream>>();
    let lane = default<silly::ExecWork>();
    print(connection.listener_id, owner.requests.len, slot.request_count, stream.active, lane.listener_id);
}
"""
NAMES = {
    "silly_Connection_g5": "H1 connection",
    "silly_H2OwnerStorage_g5": "H2 owner",
    "silly_H2RequestSlot_g5": "H2 request",
    "silly_StreamSlot_g5_silly_NoStream_g5": "stream slot",
    "silly_ExecWork_g5": "executor work",
}


def measure(source, destination):
    (source / "layout_probe.goose").write_text(PROBE)
    subprocess.run(["goose", "-o", str(destination), "layout_probe.goose", "--offline"],
                   cwd=source, check=True)
    result = subprocess.run(["clang", "-Xclang", "-fdump-record-layouts-complete", "-fsyntax-only",
                             str(destination)], check=True, capture_output=True, text=True)
    sizes = {}
    for section in result.stdout.split("*** Dumping AST Record Layout"):
        match = re.search(r"^\s*0 \| struct (\w+)\s*$", section, re.M)
        if match and match[1] in NAMES:
            size = re.search(r"\[sizeof=(\d+), align=\d+\]", section)
            sizes[NAMES[match[1]]] = int(size[1])
    assert len(sizes) == len(NAMES), sizes
    return sizes


def main():
    with tempfile.TemporaryDirectory(prefix="silly-rewrite-layout-", dir=Path.home()) as directory:
        work = Path(directory)
        base = work / "base"
        base.mkdir()
        archive = work / "base.tar"
        with archive.open("wb") as stream:
            subprocess.run(["git", "archive", "5cb73cc"], cwd=ROOT, stdout=stream, check=True)
        subprocess.run(["tar", "-xf", str(archive), "-C", str(base)], check=True)
        shutil.copytree(ROOT / "vendors/quill", base / "vendors/quill",
                        dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
        candidate = work / "candidate"
        shutil.copytree(ROOT, candidate, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        before = measure(base, work / "base.c")
        after = measure(candidate, work / "candidate.c")
        for name in NAMES.values():
            print(f"{name}: {before[name]} -> {after[name]} ({after[name] - before[name]:+d}) bytes")


if __name__ == "__main__":
    main()
