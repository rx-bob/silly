namespace tls_sni_selection_subject;

import sni from "../../suites/virtual-host/sni";

fn verify(bundle: i64, certs_dir: const u8[:]) {
    virtual_host_sni::verify_sni_plans(bundle, certs_dir);
    virtual_host_sni::verify_sni_selections(bundle, certs_dir);
}
