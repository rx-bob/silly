namespace tls_sni_selection_replay;

import.subject;

fn run(bundle: i64, certs_dir: const u8[:]) {
    tls_sni_selection_subject::verify(bundle, certs_dir);
}
