namespace tls_identity_set_replay;

import.subject;

fn run(bundle: i64, choice_bundle: i64, certs_dir: const u8[:]) {
    tls_identity_set_subject::verify(bundle, choice_bundle, certs_dir);
}
