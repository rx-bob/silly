namespace tls_identity_set_subject;

import identity_set from "../../suites/virtual-host/identity-set";

fn verify(bundle: i64, choice_bundle: i64, certs_dir: const u8[:]) {
    virtual_host_identity_set::verify_identity_sets(bundle, choice_bundle, certs_dir);
}
