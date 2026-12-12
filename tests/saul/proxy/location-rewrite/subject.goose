namespace location_rewrite_subject;

import client from "../../../../packages/client";
import silly from "../../../..";

import std;

import client.header_forwarding;
import client.location_rewrite;
import client.types;

struct TraceCase {
    label: const u8[:],
    mode: i64,
    preserve_host: bool,
    has_location: bool,
    is_relative: bool,
    origin_match: bool,
    port_match: bool,
    boundary_ok: bool,
    scheme_upgrade: bool,
    failover_idx: i64,
    location_input: const u8[:],
    upstream_url: const u8[:],
    mount_prefix: const u8[:],
}

struct ProjectedState {
    mode: i64 = 0,
    preserve_host: bool = false,
    has_location: bool = false,
    rewritten: bool = false,
    relative_preserved: bool = true,
    unrelated_untouched: bool = true,
    default_port_matched: bool = true,
    boundary_v10_untouched: bool = true,
    no_double_slash: bool = true,
    scheme_upgraded: bool = false,
    failover_member: i64 = 0,
    rewrite_calls: i64 = 0,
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
    out.append(str("{\"status\":\"accepted\",\"state\":{\"mode\":", s.mode,
        ",\"preserve_host\":", json_bool(s.preserve_host)));
    out.append(str(",\"has_location\":", json_bool(s.has_location), ",\"rewritten\":", json_bool(s.rewritten)));
    out.append(str(",\"relative_preserved\":", json_bool(s.relative_preserved)));
    out.append(str(",\"unrelated_untouched\":", json_bool(s.unrelated_untouched)));
    out.append(str(",\"default_port_matched\":", json_bool(s.default_port_matched)));
    out.append(str(",\"boundary_v10_untouched\":", json_bool(s.boundary_v10_untouched)));
    out.append(str(",\"no_double_slash\":", json_bool(s.no_double_slash)));
    out.append(str(",\"scheme_upgraded\":", json_bool(s.scheme_upgraded)));
    out.append(str(",\"failover_member\":", s.failover_member));
    out.append(str(",\"rewrite_calls\":", s.rewrite_calls, "}}"));
    return out;
}

fn has_double_slash_path(url: u8[:]) -> bool {
    let scheme_pos = find(url, "://");
    let start = if scheme_pos >= 0 {
        scheme_pos + 3
    } else {
        0
    };
    return find(url[start..], "//") >= 0;
}

fn update_projected_state(state: ProjectedState&, tc: TraceCase, out_loc: u8[:], rewritten: bool, calls: i64) {
    state.mode = tc.mode;
    state.preserve_host = tc.preserve_host;
    state.has_location = tc.has_location;
    state.rewritten = rewritten;
    state.relative_preserved = if tc.has_location && tc.is_relative {
        out_loc == tc.location_input
    } else {
        true
    };
    state.unrelated_untouched = if tc.has_location && !tc.is_relative && !tc.origin_match {
        out_loc == tc.location_input
    } else {
        true
    };
    state.default_port_matched = if tc.mode != 2 && tc.has_location && !tc.is_relative
        && tc.origin_match && tc.boundary_ok && tc.port_match {
            rewritten
    } else {
        true
    };
    state.boundary_v10_untouched = if tc.mode != 2 && tc.has_location && !tc.is_relative
        && tc.origin_match && tc.port_match && !tc.boundary_ok {
            out_loc == tc.location_input
    } else {
        true
    };
    state.no_double_slash = !has_double_slash_path(out_loc);
    state.scheme_upgraded = rewritten && tc.preserve_host && tc.scheme_upgrade
        && starts_with(out_loc, "https://");
    state.failover_member = tc.failover_idx;
    state.rewrite_calls = calls;
}

fn trace_case(data: u8[>..]&, state: ProjectedState&, tc: TraceCase) {
    var fwd = silly_client::ForwardHeaders {
    };
    assert(silly_client::append_forward_header(fwd, "Content-Type", "text/plain"));
    if tc.has_location {
        assert(silly_client::append_forward_header(fwd, "Location", tc.location_input));
    }
    var calls: i64 = 0;
    var rewritten = false;
    var out_loc: u8[>..] = [];
    out_loc.append(tc.location_input);

    if tc.mode != 2 && silly_client::has_location_header(fwd.fields, fwd.bytes) {
        calls = 1;
        let pub_scheme = if tc.scheme_upgrade {
            "https"
        } else {
            "http"
        };
        let target = silly_client::LocationRewriteTarget {
            public_scheme: pub_scheme,
            public_authority: "public.example.com",
            mount_prefix: tc.mount_prefix,
            upstream_url: tc.upstream_url,
            host_mode: if tc.preserve_host {
                silly_client::ProxyHost.Incoming
            } else {
                silly_client::ProxyHost.Target
            },
            incoming_authority: if tc.preserve_host {
                "public.example.com"
            } else {
                ""
            },
        };
        let err = silly_client::rewrite_response_locations(fwd, target);
        assert(err == silly_client::ClientError.None);
        let h = silly_client::forward_header(fwd, 1);
        out_loc.clear();
        out_loc.append(h.value);
        rewritten = out_loc != tc.location_input;
    }

    update_projected_state(state, tc, out_loc, rewritten, calls);

    let act = str("{\"name\":\"evaluate\",\"args\":[", tc.mode, ",", json_bool(tc.preserve_host), ",",
        json_bool(tc.has_location), ",", json_bool(tc.is_relative), ",",
        json_bool(tc.origin_match), ",", json_bool(tc.port_match), ",",
        json_bool(tc.boundary_ok), ",", json_bool(tc.scheme_upgrade), ",",
        tc.failover_idx, "]}");
    data.append(str(tc.label, "\t", act, "\t", json_state(state), "\n"));
}
