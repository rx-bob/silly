#!/usr/bin/env python3
"""Verify live TLS stapling with stock OpenSSL and the local fixture CA.
Usage: wire.py CONNECT_HOST PORT SERVER_NAME CA_CERT LEAF_CERT ISSUER_CERT EXPECTED_DER
       [--openssl /path/to/openssl] [--tls 1.2|1.3] [--no-request]
       [--no-staple] [--sigalgs LIST]
The C client verifies TLS chain/hostname, and when expected, OCSP signer/CertID/status and exact DER.
"""
from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("connect_host")
    parser.add_argument("port", type=int)
    parser.add_argument("servername")
    parser.add_argument("ca", type=pathlib.Path)
    parser.add_argument("leaf", type=pathlib.Path)
    parser.add_argument("issuer", type=pathlib.Path)
    parser.add_argument("response", type=pathlib.Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--cc", default=shutil.which("cc") or shutil.which("clang"))
    parser.add_argument("--tls", choices=("1.2", "1.3"), default="1.3")
    parser.add_argument("--no-request", action="store_true", help="do not send status_request")
    parser.add_argument("--no-staple", action="store_true", help="require a verified ordinary handshake without a staple")
    parser.add_argument("--sigalgs", default="-", help="OpenSSL signature algorithms list, for example ecdsa_secp256r1_sha256")
    args = parser.parse_args()
    if not args.cc:
        raise RuntimeError("C compiler not found")

    openssl_path = pathlib.Path(shutil.which(args.openssl) or args.openssl).resolve()
    prefix = openssl_path.parent.parent
    with tempfile.TemporaryDirectory(prefix="silly-ocsp-wire-") as directory:
        binary = pathlib.Path(directory) / "wire-client"
        subprocess.run([
            args.cc, "-O2", "-I", str(prefix / "include"),
            str(pathlib.Path(__file__).parent / "native" / "wire_client.c"), "-o", str(binary),
            "-L", str(prefix / "lib"), "-lssl", "-lcrypto",
        ], check=True)
        subprocess.run([
            str(binary), args.connect_host, str(args.port), args.servername, str(args.ca),
            str(args.leaf), str(args.issuer), "-" if args.no_staple or args.no_request else str(args.response),
            args.tls, "0" if args.no_request else "1", args.sigalgs,
        ], check=True, timeout=15)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
