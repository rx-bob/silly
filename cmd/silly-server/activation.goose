namespace standalone;

import silly from "../..";

import os;
import std;

import prepare;
import http3.runtime;

struct SiteActivation {
    ready: bool = false,
    listeners: silly_transport::Descriptor[..4] = [],
    unix: silly_transport::UnixActivation = silly_transport::UnixActivation {
    },
}

fn report_unix_activation(path: const u8[:], prepared: PreparedSite&, result: silly_transport::UnixActivation&) {
    if result.stage != silly_transport::UnixStage.None {
        let mark = match result.stage {
            Owner => prepared.unix_owner_origin,
            Group => prepared.unix_group_origin,
            Ownership => prepared.unix_owner_origin,
            Permission => prepared.unix_permission_origin,
            _ => prepared.unix_path_origin,
        };
        if mark.source.len > 0 {
            write_stderr(str(mark.source, ":", mark.line, ":", mark.column, ": "));
        } else {
            write_stderr(str(path, ": "));
        }
        let stage = match result.stage {
            Owner => "owner lookup",
            Group => "group lookup",
            Parent => "parent open",
            Socket => "socket setup",
            Bind => "bind",
            Capture => "identity capture",
            Ownership => "ownership",
            Permission => "permission",
            Listen => "listen",
            None => "",
        };
        write_stderr(str("listen: ", stage, " failed for ", prepared.unix_path));
        let lookup = result.stage == silly_transport::UnixStage.Owner
            || result.stage == silly_transport::UnixStage.Group;
        if lookup && result.error == silly_transport::silly_unix_account_buffer_error() {
            write_stderr(str(" (account lookup buffer limit, system error ", result.error, ")"));
        } else if result.error != 0 {
            write_stderr(str(" (system error ", result.error, ")"));
        } else if lookup {
            write_stderr(" (account not found)");
        }
        if mark.parent_source.len > 0 {
            write_stderr(str(" (included from ", mark.parent_source, ":", mark.parent_line, ")"));
        }
        write_stderr("\n");
    }
    if result.cleanup_failed {
        write_stderr(str(path, ": listen: Unix cleanup failed for ", prepared.unix_path,
            " (system error ", result.cleanup_error, ")\n"));
    }
    if result.retained_path {
        write_stderr(str(path, ": listen: possible retained Unix socket ", prepared.unix_path, "\n"));
    }
}

fn activate_site(path: const u8[:], prepared: PreparedSite&, check_only: bool) -> SiteActivation {
    var result = SiteActivation {
    };
    if prepared.listen_kind == ListenKind.Unix {
        result.unix = silly_transport::acquire_unix(prepared.unix_path, prepared.unix_owner,
            prepared.unix_group, prepared.unix_permission, check_only);
        report_unix_activation(path, prepared, result.unix);
        result.ready = result.unix.stage == silly_transport::UnixStage.None && !result.unix.cleanup_failed;
        if result.ready && !check_only {
            result.listeners.push(silly_transport::take_unix_listener(result.unix));
        }
    } else {
        let ip = activate_ip_site(path, prepared, check_only);
        result.ready = ip.error == silly_transport::ActivationError.None;
        result.listeners = ip.listeners;
        if result.ready && check_only && prepared.quic_enabled {
            if !quic_runtime_check(path, prepared) {
                result.ready = false;
            }
        }
    }
    return result;
}

fn activate_ip_site(path: const u8[:], prepared: PreparedSite&, check_only: bool) -> silly_transport::Activation {
    var plan = silly_transport::resolve_endpoints(prepared.address, prepared.port, prepared.has_address);
    if plan.ready && !site_options_valid_for_listeners(prepared, plan.endpoints.len) {
        let mark = prepared.max_connections_mark;
        if mark.source.len > 0 {
            write_stderr(str(mark.source, ":", mark.line, ":", mark.column, ": "));
        } else {
            write_stderr(str(path, ": "));
        }
        write_stderr("max-connections exceeds application poll budget for resolved listener count\n");
        return silly_transport::Activation {
            error: silly_transport::ActivationError.Capacity,
            ..
        };
    }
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

fn retire_site_resources<Close, Retire>(activation: SiteActivation&) -> bool {
    var ok = true;
    for i in activation.listeners.len {
        if activation.listeners[i].fd >= 0 {
            let closed = Close(activation.listeners[i]);
            ok = ok && closed;
        }
    }
    if activation.unix.path.parent.fd >= 0 {
        let retired = Retire(activation.unix);
        ok = ok && retired;
    }
    return ok;
}

fn release_site(path: const u8[:], prepared: PreparedSite&, activation: SiteActivation&) -> bool {
    fn close_listener(listener: silly_transport::Descriptor&) -> bool {
        let closed = silly_transport::close(listener);
        if closed.status != silly_transport::IoStatus.Ready {
            write_stderr(str(path, ": listener cleanup failed (system error ", closed.error, ")\n"));
            return false;
        }
        return true;
    }

    fn retire_path(unix: silly_transport::UnixActivation&) -> bool {
        silly_transport::retire_unix(unix);
        report_unix_activation(path, prepared, unix);
        return !unix.cleanup_failed;
    }

    return retire_site_resources(activation, close_listener, retire_path);
}
