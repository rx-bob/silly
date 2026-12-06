namespace tls_raw_public_key_replay;

import replay from "../mixed-rpk";

fn run(rpk_bundle: i64, mixed_bundle: i64, certs_dir: const u8[:]) {
    tls_mixed_rpk_replay::run(rpk_bundle, mixed_bundle, certs_dir);
}
