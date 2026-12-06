namespace tls_mixed_rpk_subject;

import subject from "../raw-public-key";

fn verify(rpk_bundle: i64, mixed_bundle: i64, certs_dir: const u8[:]) {
    tls_raw_public_key_subject::verify(rpk_bundle, mixed_bundle, certs_dir);
}
