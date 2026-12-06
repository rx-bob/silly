namespace tls_raw_public_key_subject;

import rpk from "../../suites/virtual-host/rpk";

fn verify(rpk_bundle: i64, mixed_bundle: i64, certs_dir: const u8[:]) {
    virtual_host_rpk::verify_rpk(rpk_bundle, mixed_bundle, certs_dir);
}
