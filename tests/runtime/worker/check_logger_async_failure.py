"""Run the live HTTP failure fixture and verify its only diagnostic."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[3]
with tempfile.TemporaryDirectory(prefix="silly-async-failure-") as temporary:
    binary = Path(temporary) / "server-test"
    subprocess.run(
        ["goose", "build", "tests/runtime/worker/logger_async_failure_server_test.goose",
         "--offline", "--debug", "-o", str(binary)],
        cwd=root, check=True,
    )
    result = subprocess.run([str(binary)], cwd=root, capture_output=True, text=True,
                            timeout=15, check=True)
    expected = "silly: cannot start async logger; access logging disabled\n"
    assert result.stderr == expected, repr(result.stderr)
    assert result.stdout == "", repr(result.stdout)
