namespace upstream_headers_subject;

import client from "../../../../packages/client";
import silly from "../../../..";

import std;

import client.forward_tokens;
import client.header_forwarding;
import client.request;
import client.types;

struct TraceCase {
    label: const u8[:],
    host_mode: i64,
    auth_mode: i64,
    auto_decode: bool,
    emit_via: bool,
    has_cookie_unset: bool,
    cookie_exhausted: bool,
    has_unsetunless: bool,
    targets_prohibited: bool,
    targets_conn_token: bool,
    targets_ae: bool,
    mutates_via: bool,
    empty_program: bool,
}

struct ProjectedState {
    host_mode: i64 = 0,
    auth_mode: i64 = 0,
    auto_decode: bool = false,
    emit_via: bool = true,
    has_host_out: bool = false,
    has_auth_out: bool = false,
    has_hop_out: bool = false,
    has_conn_token_out: bool = false,
    has_via_out: bool = false,
    cookie_case_exact: bool = true,
    empty_cookie_dropped: bool = true,
    non_cookie_untouched: bool = true,
    fast_path_exact: bool = true,
    override_accepted: bool = false,
    last_rejected: bool = false,
}

fn json_bool(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn json_state(s: ProjectedState) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(str("{\"status\":\"accepted\",\"state\":{\"host_mode\":", s.host_mode,
        ",\"auth_mode\":", s.auth_mode));
    out.append(str(",\"auto_decode\":", json_bool(s.auto_decode), ",\"emit_via\":", json_bool(s.emit_via)));
    out.append(str(",\"has_host_out\":", json_bool(s.has_host_out), ",\"has_auth_out\":", json_bool(s.has_auth_out)));
    out.append(str(",\"has_hop_out\":", json_bool(s.has_hop_out)));
    out.append(str(",\"has_conn_token_out\":", json_bool(s.has_conn_token_out)));
    out.append(str(",\"has_via_out\":", json_bool(s.has_via_out)));
    out.append(str(",\"cookie_case_exact\":", json_bool(s.cookie_case_exact)));
    out.append(str(",\"empty_cookie_dropped\":", json_bool(s.empty_cookie_dropped)));
    out.append(str(",\"non_cookie_untouched\":", json_bool(s.non_cookie_untouched)));
    out.append(str(",\"fast_path_exact\":", json_bool(s.fast_path_exact)));
    out.append(str(",\"override_accepted\":", json_bool(s.override_accepted)));
    out.append(str(",\"last_rejected\":", json_bool(s.last_rejected), "}}"));
    return out;
}

fn has_header(fwd: silly_client::ForwardHeaders&, name: u8[:]) -> bool {
    for index in fwd.fields.len {
        if silly::header_name_equal(silly_client::forward_header(fwd, index).name, name) {
            return true;
        }
    }
    return false;
}

fn header_value_of(fwd: silly_client::ForwardHeaders&, name: u8[:]) -> const u8[:] {
    for index in fwd.fields.len {
        let h = silly_client::forward_header(fwd, index);
        if silly::header_name_equal(h.name, name) {
            return h.value;
        }
    }
    return "";
}

fn build_request_views(cookie_exhausted: bool) -> silly::HeaderView[>..] {
    var views: silly::HeaderView[>..] = [];
    views.push(silly::HeaderView {
        name: "Host",
        value: "api.example.com"
    });
    views.push(silly::HeaderView {
        name: "Authorization",
        value: "Bearer tok"
    });
    views.push(silly::HeaderView {
        name: "Connection",
        value: "X-Conn-Hop"
    });
    views.push(silly::HeaderView {
        name: "X-Conn-Hop",
        value: "hop"
    });
    views.push(silly::HeaderView {
        name: "HTTP2-Settings",
        value: "h2"
    });
    views.push(silly::HeaderView {
        name: "X-Keep",
        value: "1"
    });
    views.push(silly::HeaderView {
        name: "Cookie",
        value: if cookie_exhausted {
            "session=a"
        } else {
            "session=a; Session=b; locale=en"
        }
    });
    return views;
}

fn build_program(rules: silly::UpstreamHeaderRules&, tc: TraceCase) {
    if tc.empty_program {
        return;
    }
    if tc.has_unsetunless {
        rules.unset_unless(["X-Keep", "Cookie", "Via"]);
    }
    if tc.has_cookie_unset {
        rules.unset_cookies(["session"]);
    }
    if tc.targets_conn_token {
        rules.set("X-Conn-Hop", "leak");
    }
    if tc.targets_ae {
        rules.set("Accept-Encoding", "br");
    }
    if tc.mutates_via {
        rules.append("Via", "edge-2");
    }
    if !tc.has_unsetunless && !tc.has_cookie_unset && !tc.targets_conn_token
        && !tc.targets_ae && !tc.mutates_via {
            rules.set("X-Edge", "fra-01");
    }
}

fn trace_configure_if_changed(data: u8[>..]&, state: ProjectedState&, tc: TraceCase) {
    if tc.host_mode != state.host_mode || tc.auth_mode != state.auth_mode
        || tc.auto_decode != state.auto_decode || tc.emit_via != state.emit_via {
            state.host_mode = tc.host_mode;
            state.auth_mode = tc.auth_mode;
            state.auto_decode = tc.auto_decode;
            state.emit_via = tc.emit_via;
            let cfg_act = str("{\"name\":\"configure\",\"args\":[", tc.host_mode, ",", tc.auth_mode, ",",
                json_bool(tc.auto_decode), ",", json_bool(tc.emit_via), "]}");
            data.append(str(tc.label, "-cfg\t", cfg_act, "\t", json_state(state), "\n"));
    }
}

fn record_apply_outcome(
    data: u8[>..]&,
    state: ProjectedState&,
    tc: TraceCase,
    fwd: silly_client::ForwardHeaders
) {
    let rejected = fwd.error != silly_client::ClientError.None;
    let cookie_val = header_value_of(fwd, "Cookie");
    state.has_host_out = !rejected && has_header(fwd, "Host");
    state.has_auth_out = !rejected && has_header(fwd, "Authorization");
    state.has_hop_out = !rejected && has_header(fwd, "HTTP2-Settings");
    state.has_conn_token_out = !rejected && has_header(fwd, "X-Conn-Hop");
    state.has_via_out = !rejected && has_header(fwd, "Via");
    state.cookie_case_exact = if rejected || !tc.has_cookie_unset || tc.cookie_exhausted {
        true
    } else {
        cookie_val == "Session=b; locale=en"
    };
    state.empty_cookie_dropped = if rejected || !tc.cookie_exhausted {
        true
    } else {
        !has_header(fwd, "Cookie")
    };
    state.non_cookie_untouched = if rejected || !tc.has_cookie_unset {
        true
    } else {
        has_header(fwd, "X-Keep")
    };
    state.fast_path_exact = if rejected {
        false
    } else {
        tc.empty_program
    };
    state.override_accepted = !rejected && !tc.empty_program;
    state.last_rejected = rejected;
    let apply_act = str("{\"name\":\"apply_rules\",\"args\":[", json_bool(tc.has_cookie_unset), ",",
        json_bool(tc.cookie_exhausted), ",", json_bool(tc.has_unsetunless), ",",
        json_bool(tc.targets_prohibited), ",", json_bool(tc.targets_conn_token), ",",
        json_bool(tc.targets_ae), ",", json_bool(tc.mutates_via), ",",
        json_bool(tc.empty_program), "]}");
    data.append(str(tc.label, "\t", apply_act, "\t", json_state(state), "\n"));
}

fn trace_case(data: u8[>..]&, state: ProjectedState&, tc: TraceCase) {
    trace_configure_if_changed(data, state, tc);
    let views = build_request_views(tc.cookie_exhausted);
    let req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        method: "GET",
        target: "/v1",
        headers: views,
        ..
    };
    var rules = silly::UpstreamHeaderRules {
    };
    build_program(rules, tc);
    var ovr: silly_client::RequestHeader[>..] = [];
    if tc.targets_prohibited {
        ovr.push(silly_client::RequestHeader {
            name: "HTTP2-Settings",
            value: "bad"
        });
    }
    let host_enum = if tc.host_mode == 1 {
        silly_client::ProxyHost.Incoming
    } else if tc.host_mode == 2 {
        silly_client::ProxyHost.Override
    } else {
        silly_client::ProxyHost.Target
    };
    let auth_enum = if tc.auth_mode == 1 {
        silly_client::ProxyAuthorization.Incoming
    } else if tc.auth_mode == 2 {
        silly_client::ProxyAuthorization.Override
    } else {
        silly_client::ProxyAuthorization.None
    };
    var fwd = silly_client::forward_request_headers(req, ovr, silly_client::ForwardPolicy {
        authorization: auth_enum,
        authorization_value: "Bearer ovr",
        host: host_enum,
        host_value: "ovr.example.com",
        decoding: if tc.auto_decode {
            silly_client::ContentDecoding.Automatic
        } else {
            silly_client::ContentDecoding.Raw
        },
        emit_via_header: tc.emit_via,
        header_rules: rules.program(),
        ..
    });
    record_apply_outcome(data, state, tc, fwd);
}
