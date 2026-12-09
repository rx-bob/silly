#!/usr/bin/env python3
"""Run Silly provider wire acceptance against locally generated ordinary CA fixtures.
Usage: wire_fixture.py PROVIDER_FIXTURE_BINARY [--openssl /path/to/openssl]
Build the server with `goose build tests/standalone/ocsp/provider_fixture.goose --offline`.
"""
from __future__ import annotations

import argparse
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from provider import main as generate_provider


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_ready(port: int, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"provider fixture exited early ({process.returncode})")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("provider fixture did not listen within 10 seconds")


def run_wire(script: pathlib.Path, root: pathlib.Path, port: int, name: str,
             leaf: str, response: str, openssl: str, tls: str,
             sigalgs: str = "-", no_request: bool = False, no_staple: bool = False) -> None:
    command = [sys.executable, str(script), "127.0.0.1", str(port), name,
               str(root / "ca.pem"), str(root / leaf), str(root / "ca.pem"),
               str(root / response), "--openssl", openssl, "--tls", tls,
               "--sigalgs", sigalgs]
    if no_request:
        command.append("--no-request")
    if no_staple:
        command.append("--no-staple")
    subprocess.run(command, check=True, timeout=30)


def serve(binary: pathlib.Path, root: pathlib.Path, mode: str, openssl: str) -> None:
    port = free_port()
    command = [str(binary), str(root / "site-chain.pem"), str(root / "site.key"),
               str(root / "site-ecdsa-chain.pem"), str(root / "site-ecdsa.key"),
               str(root / "sibling-chain.pem"), str(root / "sibling.key"),
               str(root / "site-good.der"), str(root / "site-ecdsa-good.der"),
               str(root / "sibling-good.der"), str(port), mode]
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        wait_ready(port, process)
        wire = pathlib.Path(__file__).parent.parent / "wire.py"
        if mode == "enabled":
            run_wire(wire, root, port, "example.test", "site.pem", "site-good.der", openssl,
                     "1.2", "rsa_pss_rsae_sha256")
            run_wire(wire, root, port, "example.test", "site.pem", "site-good.der", openssl,
                     "1.3", "rsa_pss_rsae_sha256")
            run_wire(wire, root, port, "example.test", "site-ecdsa.pem", "site-ecdsa-good.der", openssl,
                     "1.2", "ecdsa_secp256r1_sha256")
            run_wire(wire, root, port, "example.test", "site-ecdsa.pem", "site-ecdsa-good.der", openssl,
                     "1.3", "ecdsa_secp256r1_sha256")
            run_wire(wire, root, port, "sibling.example.test", "sibling.pem", "sibling-good.der", openssl,
                     "1.3")
            run_wire(wire, root, port, "example.test", "site.pem", "site-good.der", openssl,
                     "1.3", "rsa_pss_rsae_sha256", no_request=True)
        elif mode == "mixed":
            for tls in ("1.2", "1.3"):
                run_wire(wire, root, port, "example.test", "site.pem", "site-good.der", openssl,
                         tls, "rsa_pss_rsae_sha256")
                run_wire(wire, root, port, "sibling.example.test", "sibling.pem", "sibling-good.der", openssl,
                         tls, "rsa_pss_rsae_sha256", no_staple=True)
        else:
            for tls in ("1.2", "1.3"):
                run_wire(wire, root, port, "example.test", "site.pem", "site-good.der", openssl,
                         tls, "rsa_pss_rsae_sha256", no_staple=True)
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        if process.returncode not in (0, -15):
            error = process.stderr.read().decode("utf-8", "replace") if process.stderr else ""
            raise RuntimeError(f"provider fixture exited {process.returncode}: {error}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="silly-ocsp-wire-") as temporary:
        root = pathlib.Path(temporary)
        sys.argv = [str(pathlib.Path(__file__).parent.parent / "provider.py"), str(root), "--openssl", args.openssl]
        generate_provider()
        for mode in ("enabled", "mixed", "disabled"):
            serve(args.binary.resolve(), root, mode, args.openssl)
    print("Silly OCSP provider selection, wire verification and disabled handshakes passed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
