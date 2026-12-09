#!/usr/bin/env python3
"""Create ordinary local CA, delegated OCSP signer, and stock OpenSSL responses.

Usage: provider.py OUTPUT_DIR [--openssl /path/to/openssl]
Produces ca.pem, leaf chains for RSA, ECDSA and sibling identities, responder.pem,
and matching GOOD plus revoked/unknown DER responses.
"""
from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import sys


def run(openssl: str, *args: str, cwd: pathlib.Path) -> None:
    subprocess.run([openssl, *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=pathlib.Path)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    (root / "newcerts").mkdir(exist_ok=True)
    (root / "index.txt").write_text("")
    (root / "serial").write_text("1000\n")
    (root / "crlnumber").write_text("1000\n")

    config = root / "openssl.cnf"
    config.write_text(f"""[ ca ]
default_ca = local_ca
[ local_ca ]
dir = {root}
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/ca.pem
private_key = $dir/ca.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_days = 7
default_crl_days = 2
policy = policy_any
x509_extensions = server_cert
copy_extensions = copy
unique_subject = no
[ policy_any ]
commonName = supplied
[ req ]
distinguished_name = req_dn
x509_extensions = ca_ext
prompt = no
[ req_dn ]
CN = local OCSP fixture CA
[ ca_ext ]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
[ server_cert_site ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
authorityInfoAccess = OCSP;URI:http://127.0.0.1:8888
[ server_cert_ecdsa ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
authorityInfoAccess = OCSP;URI:http://127.0.0.1:8888
[ server_cert_sibling ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:sibling.example.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
authorityInfoAccess = OCSP;URI:http://127.0.0.1:8888
[ server_cert_unknown ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:unknown.example.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
authorityInfoAccess = OCSP;URI:http://127.0.0.1:8888
[ responder_cert ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
""")

    run(args.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
        "-config", str(config), "-keyout", "ca.key", "-out", "ca.pem", cwd=root)

    def issue(name: str, extension: str, dns: str | None = None, key_type: str = "rsa:2048") -> None:
        csr_config = root / f"{name}.cnf"
        csr_config.write_text(f"""[ req ]
distinguished_name = req_dn
prompt = no
[ req_dn ]
CN = {dns or name}
""")
        key_args = ["-new", "-newkey", key_type]
        if key_type == "ec":
            key_args += ["-pkeyopt", "ec_paramgen_curve:P-256"]
        run(args.openssl, "req", *key_args, "-nodes", "-config", str(csr_config),
            "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=root)
        run(args.openssl, "ca", "-batch", "-config", str(config), "-extensions", extension,
            "-in", f"{name}.csr", "-out", f"{name}.pem", cwd=root)

    issue("site", "server_cert_site", "example.test")
    issue("sibling", "server_cert_sibling", "sibling.example.test")
    issue("site-ecdsa", "server_cert_ecdsa", "example.test", "ec")
    issue("responder", "responder_cert")
    (root / "site-chain.pem").write_bytes((root / "site.pem").read_bytes() + (root / "ca.pem").read_bytes())
    (root / "sibling-chain.pem").write_bytes((root / "sibling.pem").read_bytes() + (root / "ca.pem").read_bytes())
    (root / "site-ecdsa-chain.pem").write_bytes((root / "site-ecdsa.pem").read_bytes() + (root / "ca.pem").read_bytes())

    def response(cert: str, output: str) -> None:
        run(args.openssl, "ocsp", "-index", "index.txt", "-CA", "ca.pem", "-issuer", "ca.pem",
            "-rsigner", "responder.pem", "-rkey", "responder.key", "-cert", f"{cert}.pem",
            "-respout", output, "-ndays", "1", cwd=root)

    response("site", "site-good.der")
    response("sibling", "sibling-good.der")
    response("site-ecdsa", "site-ecdsa-good.der")
    run(args.openssl, "ca", "-batch", "-config", str(config), "-revoke", "site.pem",
        "-crl_reason", "keyCompromise", cwd=root)
    response("site", "site-revoked.der")
    run(args.openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=unknown.example.test",
        "-keyout", "unknown.key", "-out", "unknown.csr", cwd=root)
    run(args.openssl, "x509", "-req", "-in", "unknown.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "2", "-out", "unknown.pem", "-extfile", str(config),
        "-extensions", "server_cert_unknown", cwd=root)
    response("unknown", "unknown.der")

    for path in sorted(root.glob("*.der")):
        if path.stat().st_size > 65536:
            raise SystemExit(f"response exceeds 64 KiB: {path}")

    repository = pathlib.Path(__file__).resolve().parents[3]
    harness = root / "provider-check"
    compiler = shutil.which("cc") or shutil.which("clang")
    if not compiler:
        raise SystemExit("C compiler not found")
    openssl_path = pathlib.Path(shutil.which(args.openssl) or args.openssl).resolve()
    prefix = openssl_path.parent.parent
    subprocess.run([
        compiler, "-O2", "-I", str(prefix / "include"), "-I", str(repository / "native"),
        str(pathlib.Path(__file__).parent / "native" / "provider_check.c"),
        str(repository / "packages/tls/native/ocsp/identity.c"),
        str(repository / "packages/tls/native/ocsp/verification.c"),
        str(repository / "packages/tls/native/ocsp/publication.c"),
        str(repository / "packages/tls/native/ocsp/callback.c"),
        "-o", str(harness), "-L", str(prefix / "lib"), "-lssl", "-lcrypto", "-pthread",
    ], check=True)
    subprocess.run([str(harness), str(root)], check=True)
    print(root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
