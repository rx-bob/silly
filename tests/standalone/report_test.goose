import tls from "../../packages/tls";

import std;

import tls.provider;

fn::main() {
    var version: u8[256] = [0; 256];
    var groups: u8[65536] = [0; 65536];
    var again: u8[65536] = [0; 65536];
    assert(silly_tls::silly_tls_linked_version(version) > 0);
    let size = silly_tls::silly_tls_key_exchanges(groups);
    assert(size > 0);
    assert(size == silly_tls::silly_tls_key_exchanges(again));
    assert(groups[..size] == again[..size]);
    assert(find(groups[..size], "not-a-real-tls-group") < 0);
    var too_small: u8[1] = [0];
    assert(silly_tls::silly_tls_key_exchanges(too_small) < 0);
}
