namespace standalone;

import tls from "../../packages/tls";

import os;
import std;

import release_identity;
import tls.provider;

fn version_report() -> bool {
    var version: u8[256] = [0; 256];
    var groups: u8[65536] = [0; 65536];
    let version_size = silly_tls::silly_tls_linked_version(version);
    let groups_size = silly_tls::silly_tls_key_exchanges(groups);
    if version_size <= 0 || groups_size <= 0 {
        write_stderr("silly-server: linked TLS provider capability query failed\n");
        return false;
    }
    write_stdout("silly-server\n");
    standalone::write_release_identity();
    write_stdout(str("TLS library: ", version[..version_size], "\n"));
    write_stdout("Features: HTTP/1, HTTP/2, TLS, static files, managed worker lifecycle, offline config test\n");
    write_stdout("Managed TLS: ACME HTTP-01, OCSP stapling, session tickets (provider-dependent)\n");
    let scope = silly_tls::silly_tls_key_exchanges_scope();
    if scope == 1 {
        write_stdout("TLS key exchanges (implemented provider groups):\n");
    } else if scope == 2 {
        write_stdout("TLS key exchanges (provider TLS-GROUP capabilities, configuration-verified):\n");
    } else {
        write_stdout("TLS key exchanges (verified common groups; enumeration unavailable):\n");
    }
    write_stdout(groups[..groups_size]);
    return true;
}
