namespace standalone;

import tls from "../../../packages/tls";

import configuration.ocsp;
import configuration.types;
import tls.ocsp;

fn prepare_ocsp_context(context: i64, policies: OcspSettings[:]) -> i64 {
    var flags: i64[..8] = [];
    var enabled = false;
    for settings in policies {
        let flag = ocsp_policy_flag(settings);
        flags.push(flag);
        enabled = enabled || flag != 0;
    }
    if !enabled {
        return 0;
    }
    return silly_tls::silly_tls_ocsp_context_prepare_policies(context, flags);
}
