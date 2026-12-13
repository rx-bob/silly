namespace silly;

import std;

import src.http.response.response_identity;
import src.http.response.response_identity_options;
import src.policy.header_rewrite.header_rewrite_types;
import src.server.connection.connection;
import src.server.core.server_options;
import src.tunnel.tunnel_types;

let EMPTY_ACCESS_HEADER_STORAGE: HeaderField[0] = [];

struct ConnectionBuffers {
    input: u8[:],
    head: u8[:],
    body: u8[:],
    request: u8[:],
    staging: u8[:],
    hooks: HookState&,
    identity: ResponseIdentityOptions = ResponseIdentityOptions {
    },
    date_cache: ResponseDateCache[:] = EMPTY_RESPONSE_DATE_CACHE,
    informational: u8[:] = EMPTY_INFORMATIONAL_STORAGE,
    access_headers: HeaderField[:] = EMPTY_ACCESS_HEADER_STORAGE,
    rewrite_plan: HeaderRewritePlanView = HeaderRewritePlanView {
    },
    tunnels: TunnelStorage? = null,
}
struct BodyAdmission {
    streamed: bool = false,
    execution_lane: i64 = -1,
    complete_response: bool = false,
    status: i32 = 0,
    cap: i64,
    route_id: i64 = -1,
    policy_route_id: i64 = -1,
    raw_suffix_start: i64 = -1,
    route_result: RouteMatchResult = RouteMatchResult.NotFound,
    selection: CompletionSelection = CompletionSelection.Unavailable,
    host: HostSelection = HostSelection {
    },
}

fn body_admission(driver: NoState&, parsed: ParsedHead, cap: i64) -> BodyAdmission {
    return BodyAdmission {
        status: if parsed.method == "GET" {
            0
        } else {
            501
        },
        cap: cap,
    };
}

fn body_admission<R>(driver: RoutePlan<R>&, parsed: ParsedHead, cap: i64) -> BodyAdmission {
    return body_admission(driver, parsed, cap, HostContext {
        });
}

fn body_admission<R, A>(driver: RouteDriver<R, A> & , parsed: ParsedHead, cap: i64) -> BodyAdmission {
    return body_admission(driver.plan, parsed, cap);
}

fn body_admission<R, A>(driver: LifecycleDriver<R, A> & , parsed: ParsedHead, cap: i64) -> BodyAdmission {
    return body_admission(driver.plan, parsed, cap);
}

fn body_admission(driver: NoState&, parsed: ParsedHead, cap: i64, host: HostContext) -> BodyAdmission {
    return body_admission(driver, parsed, cap);
}

fn body_admission<R>(driver: RoutePlan<R>&, parsed: ParsedHead, cap: i64, host: HostContext) -> BodyAdmission {
    if driver.issue.error != RouteError.None {
        return BodyAdmission {
            status: 400,
            cap: cap,
            selection: CompletionSelection.Unavailable,
            ..
        };
    }
    let host_sel = host_select(driver, host);
    if host_sel.status == HostSelectStatus.Unmatched {
        return BodyAdmission {
            status: if host.authority.len == 0 {
                400
            } else {
                421
            },
            cap: cap,
            selection: CompletionSelection.Unavailable,
            host: host_sel,
            ..
        };
    }
    return admit_scoped_route(driver, parsed, cap, host_sel);
}

fn admit_scoped_route<R>(driver: RoutePlan<R>&, parsed: ParsedHead, cap: i64,
    host_sel: HostSelection) -> BodyAdmission {
    let selected = match_scoped_route(driver, host_sel.scope, parsed.method, parsed.target);
    if selected.result != RouteMatchResult.Matched
        && selected.result != RouteMatchResult.GeneratedOptions
        && selected.result != RouteMatchResult.MethodNotAllowed {
        return BodyAdmission {
            status: if selected.result == RouteMatchResult.NotFound {
                404
            } else if selected.result == RouteMatchResult.PathLimit {
                414
            } else {
                400
            },
            cap: cap,
            route_result: selected.result,
            selection: if selected.result == RouteMatchResult.NotFound {
                CompletionSelection.NotFound
            } else {
                CompletionSelection.Unavailable
            },
            host: host_sel,
            ..
        };
    }
    if selected.result == RouteMatchResult.GeneratedOptions
        || selected.result == RouteMatchResult.MethodNotAllowed {
        return BodyAdmission {
            complete_response: true,
            cap: cap,
            policy_route_id: selected.route_id,
            route_result: selected.result,
            selection: CompletionSelection.Generated,
            host: host_sel,
            ..
        };
    }
    let route_cap = driver.entries[selected.route_id].options.body_bytes_max;
    let execution = driver.entries[selected.route_id].options.execution;
    return BodyAdmission {
        streamed: driver.entries[selected.route_id].options.body == BodyMode.Streamed,
        execution_lane: match execution {
            Inherit => -1,
            Inline => -1,
            Lane lane => lane.index,
            Serialized selected => 0,
        },
        cap: if route_cap >= 0 {
            min(cap, route_cap)
        } else {
            cap
        },
        route_id: selected.route_id,
        policy_route_id: selected.route_id,
        raw_suffix_start: selected.raw_suffix_start,
        route_result: RouteMatchResult.Matched,
        selection: CompletionSelection.Matched,
        host: host_sel,
        ..
    };
}

fn body_admission<R, A>(driver: RouteDriver<R, A> & , parsed: ParsedHead, cap: i64,
    host: HostContext) -> BodyAdmission {
    return body_admission(driver.plan, parsed, cap, host);
}

fn body_admission<R, A>(driver: LifecycleDriver<R, A> & , parsed: ParsedHead, cap: i64,
    host: HostContext) -> BodyAdmission {
    return body_admission(driver.plan, parsed, cap, host);
}

fn body_admission<R, A, S>(driver: StreamDriver<R, A, S> & , parsed: ParsedHead, cap: i64,
    host: HostContext) -> BodyAdmission {
    return body_admission(driver.lifecycle.plan, parsed, cap, host);
}

fn driver_selected_host(driver: NoState&, sel: HostSelection) -> const u8[:] {
    return "";
}

fn driver_selected_host<R>(driver: RoutePlan<R>&, sel: HostSelection) -> const u8[:] {
    return selected_host_name(driver, sel);
}

fn driver_selected_host<R, A>(driver: RouteDriver<R, A> & , sel: HostSelection) -> const u8[:] {
    return selected_host_name(driver.plan, sel);
}

fn driver_selected_host<R, A>(driver: LifecycleDriver<R, A> & , sel: HostSelection) -> const u8[:] {
    return selected_host_name(driver.plan, sel);
}

fn driver_selected_host<R, A, S>(driver: StreamDriver<R, A, S> & , sel: HostSelection) -> const u8[:] {
    return selected_host_name(driver.lifecycle.plan, sel);
}

fn client_auth_scope_allowed<D>(connection: const Connection&, driver: D&, admission: BodyAdmission) -> bool {
    if !connection.tls_scope_guard {
        return true;
    }
    if admission.host.status == HostSelectStatus.Unmatched
        && (admission.status == 400 || admission.status == 421) {
        return true;
    }
    let scope = driver_selected_host(driver, admission.host);
    return silly_transport::silly_native_tls_scope_guard(connection.tls_provider,
        connection.tls_session, connection.listener_id, scope) != 0;
}

fn request_expectation(fields: HeaderView[:]) -> i32 {
    var expected: i32 = 0;
    for field in fields {
        if !header_name_equal(field.name, "Expect") {
            continue;
        }
        var start: i64 = 0;
        for end in field.value.len + 1 {
            if end < field.value.len && field.value[end] != ',' {
                continue;
            }
            if !header_name_equal(trim_http_space(field.value[start..end]), "100-continue") {
                return 417;
            }
            expected = 100;
            start = end + 1;
        }
    }
    return expected;
}
