"""Each reviewed model defect must fail its own proof in an otherwise valid bundle."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]
CONTRACTS = {
    "FixedBody": "http/fixed-body",
    "ChunkBody": "http/chunk-body",
    "RequestHead": "http/request-head",
}
SAUL = Path(os.environ.get("SAUL_DIR") or (ROOT.parent / "libsaul")) / "zig-out/bin/saul"
MUTATIONS = [
    ("FixedBody", "initial_length", "remaining: length, consumed: 0, complete: length == 0",
     "remaining: 0, consumed: 0, complete: true"),
    ("FixedBody", "eof_preserves_boundary", "self.with(fresh: false, consumed: 0, truncated: not self.complete)", "self"),
    ("ChunkBody", "payload_requires_separator", "stage: 2, remaining:", "stage: 4, remaining:"),
    ("ChunkBody", "syntax_failure", "self.with(emitted: 256, stage: 5, wire_bytes: self.wire_bytes + width)", "self"),
    ("RequestHead", "chunked_selected", "self.with(decision: 2, length: 0)", "self.with(decision: 0, length: 0)"),
    ("RequestHead", "duplicate_host_fails", "if hosts > 1", "if false"),
]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        for machine, law, original, replacement in MUTATIONS:
            directory = CONTRACTS[machine]
            laws = ROOT / "laws" / directory / f"{machine}.laws.saul"
            proof = ROOT / "proofs" / directory / f"{machine}.proof.saul"
            subprocess.run([SAUL, "check", laws, proof], check=True, stdout=subprocess.DEVNULL)
            source = proof.read_text()
            if source.count(original) != 1:
                raise RuntimeError(f"mutation location changed for {law}")
            mutant = Path(tmp) / proof.name
            mutant.write_text(source.replace(original, replacement))
            result = subprocess.run([SAUL, "check", laws, mutant], capture_output=True, text=True)
            diagnostic = result.stdout + result.stderr
            proof_failed = re.search(r"error\[(proof_failure|counterexample)\]", diagnostic)
            if result.returncode != 1 or not proof_failed or not re.search(rf"\| proof :{law}\b", diagnostic):
                raise RuntimeError(f"expected a failed proof for {law}: {diagnostic}")
            print(f"Mutation rejected by {law}")


if __name__ == "__main__":
    main()
