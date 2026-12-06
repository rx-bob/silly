namespace tls_mixed_rpk_replay;

import.subject;

fn run(rpk_bundle: i64, mixed_bundle: i64, certs_dir: const u8[:]) {
    tls_mixed_rpk_subject::verify(rpk_bundle, mixed_bundle, certs_dir);
}
