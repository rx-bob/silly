"""Detached master startup and replacement using the same public fixture."""
import os
import sys
from reload import configure, run
import pathlib
import socket
import subprocess
import tempfile

def failures(binary):
    with tempfile.TemporaryDirectory(prefix="silly-daemon-errors-") as directory:
        cwd = pathlib.Path(directory)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        config = cwd / "silly.conf"
        for text in (configure(port, "missing").replace("error-log: error.log\n", ""),
                     configure(port, "missing").replace("error.log", "missing/log"),
                     configure(port, "missing")):
            config.write_text(text)
            result = subprocess.run([binary, "-m", "daemon"], cwd=cwd, capture_output=True, timeout=25)
            assert result.returncode != 0
            assert not (cwd / "silly.pid").exists()
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", port))
    print("daemon rejects missing/unwritable log and invalid initial worker")


if __name__ == "__main__":
    arguments = [arg for arg in sys.argv[1:] if arg != "--tls"]
    failures(os.path.abspath(arguments[0]))
    run(os.path.abspath(arguments[0]), "daemon", arguments[1] if len(arguments) > 1 else None,
        use_tls="--tls" in sys.argv)
