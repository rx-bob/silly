namespace standalone;

import tls from "../../packages/tls";

import os;
import std;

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
    write_stdout("silly-server source-tree (rank 15)\n");
    write_stdout(str("TLS library: ", version[..version_size], "\n"));
    write_stdout("Features: HTTP/1, TLS, static files, foreground worker, offline config test\n");
    write_stdout("Library-only: HTTP/2 and advanced TLS policy; not enabled by standalone config\n");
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
