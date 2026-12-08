namespace standalone;

import silly from "../..";

import os;
import std;

import prepare;

fn activate_site(path: const u8[:], prepared: PreparedSite&, check_only: bool) -> silly_transport::Activation {
    var plan = silly_transport::resolve_endpoints(prepared.address, prepared.port, prepared.has_address);
    var activation = silly_transport::activate_endpoints(plan, check_only);
    if activation.error == silly_transport::ActivationError.None {
        return activation;
    }
    let mark = prepared.listen_origin;
    if mark.source.len > 0 {
        write_stderr(str(mark.source, ":", mark.line, ":", mark.column, ": "));
    } else {
        write_stderr(str(path, ": "));
    }
    write_stderr("listen: ");
    match activation.error {
        Resolution => {
            write_stderr(str("resolution failed (resolver error ", plan.resolver_error, ")"));
        },
        Empty => {
            write_stderr("no supported endpoints");
        },
        Capacity => {
            write_stderr("more than four unique endpoints");
        },
        Probe => {
            write_stderr("family probe failed");
        },
        Setup => {
            write_stderr("socket setup failed");
        },
        Bind => {
            write_stderr("bind failed");
        },
        Cleanup => {
            write_stderr("socket cleanup failed");
        },
        None => {
        },
    }
    if activation.error == silly_transport::ActivationError.Setup
        || activation.error == silly_transport::ActivationError.Bind {
        var output: u8[46] = [0; 46];
        let length = silly_transport::endpoint_text(activation.endpoint, output);
        write_stderr(str(" IPv", activation.endpoint.family, " [", output[..length], "]:", activation.endpoint.port,
            " scope ", activation.endpoint.scope, " (", activation.acquired, "/", activation.total, " acquired)"));
    }
    if mark.parent_source.len > 0 {
        write_stderr(str(" (included from ", mark.parent_source, ":", mark.parent_line, ")"));
    }
    if activation.system_error != 0 {
        write_stderr(str(" (system error ", activation.system_error, ")"));
    }
    write_stderr("\n");
    return activation;
}
