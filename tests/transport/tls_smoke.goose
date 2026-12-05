namespace tls_smoke;

import tls from "../../tls";

fn::main() {
    let c = silly_tls::prepare("", "");
    assert(c.handle == 0);
}
