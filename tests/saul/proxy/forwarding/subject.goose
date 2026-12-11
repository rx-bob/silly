namespace forwarding_subject;

import client from "../../../../packages/client";
import silly from "../../../..";

import std;

import client.header_forwarding;
import client.proxy_protocol_v1;
import client.proxy_types;
import client.request;

struct TraceCase {
    label: const u8[:],
    emit_via: bool,
    emit_xff: bool,
    preserve_xfp: bool,
    proxy_protocol: bool,
    tls: bool,
    http_ver: i64,
    src_family: i64,
    dst_family: i64,
    has_in_xfp: bool,
    peer_cached: bool,
    local_cached: bool,
}

fn make_addr(family: i64, is_src: bool) -> silly::PeerAddress {
    if family == 4 {
        var a = silly::PeerAddress {
            family: silly::PeerFamily.Ipv4,
            origin: silly::PeerOrigin.OsPeer,
            port: if is_src {
                41000
            } else {
                443
            },
        };
        a.text.append(if is_src {
                "192.0.2.10"
            } else {
                "198.51.100.20"
            });
        return a;
    }
    if family == 6 {
        var a = silly::PeerAddress {
            family: silly::PeerFamily.Ipv6,
            origin: silly::PeerOrigin.OsPeer,
            port: if is_src {
                42000
            } else {
                8443
            },
        };
        a.text.append(if is_src {
                "2001:db8::10"
            } else {
                "2001:db8::20"
            });
        return a;
    }
    if family == 1 {
        return silly::PeerAddress {
            family: silly::PeerFamily.Unix,
            origin: silly::PeerOrigin.OsPeer,
        };
    }
    return silly::PeerAddress {
    };
}

fn header_value(out: silly_client::ForwardHeaders&, name: u8[:]) -> bool, const u8[:] {
    for i in out.fields.len {
        let h = silly_client::forward_header(out, i);
        if h.name == name {
            return true, h.value;
        }
    }
    return false, "";
}

fn pp_kind_code(line: u8[:]) -> i64 {
    if line.len == 0 {
        return 0;
    }
    if find(line, "PROXY TCP4 ") == 0 {
        return 1;
    }
    if find(line, "PROXY TCP6 ") == 0 {
        return 2;
    }
    if line == "PROXY UNKNOWN\r\n" {
        return 3;
    }
    return 99;
}

struct ProjectedState {
    emit_via: bool,
    emit_xff: bool,
    preserve_xfp: bool,
    proxy_protocol: bool,
    tls: bool = false,
    http_ver: i64 = 1,
    src_family: i64 = 0,
    dst_family: i64 = 0,
    has_in_xfp: bool = false,
    via_emitted: bool = false,
    xff_emitted: bool = false,
    xff_has_peer: bool = false,
    xfp_out: i64 = 0,
    pp_line_kind: i64 = 0,
    conn_reused: bool = false,
    fresh_connect: bool = false,
    forbid_reuse: bool = false,
    peer_syscalls: i64 = 0,
    local_syscalls: i64 = 0,
}

fn json_state(s: ProjectedState) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"emit_via\":", s.emit_via,
        ",\"emit_xff\":", s.emit_xff,
        ",\"preserve_xfp\":", s.preserve_xfp,
        ",\"proxy_protocol\":", s.proxy_protocol,
        ",\"tls\":", s.tls,
        ",\"http_ver\":", s.http_ver,
        ",\"src_family\":", s.src_family,
        ",\"dst_family\":", s.dst_family,
        ",\"has_in_xfp\":", s.has_in_xfp,
        ",\"via_emitted\":", s.via_emitted,
        ",\"xff_emitted\":", s.xff_emitted,
        ",\"xff_has_peer\":", s.xff_has_peer,
        ",\"xfp_out\":", s.xfp_out,
        ",\"pp_line_kind\":", s.pp_line_kind,
        ",\"conn_reused\":", s.conn_reused,
        ",\"fresh_connect\":", s.fresh_connect,
        ",\"forbid_reuse\":", s.forbid_reuse,
        ",\"peer_syscalls\":", s.peer_syscalls,
        ",\"local_syscalls\":", s.local_syscalls, "}}");
}

fn forward_xfp_code(fwd: silly_client::ForwardHeaders) -> i64 {
    let has_xfp, xfp_val = header_value(fwd, "X-Forwarded-Proto");
    if !has_xfp {
        return 0;
    }
    if xfp_val == "spoofed" {
        return 1;
    }
    if xfp_val == "http" {
        return 2;
    }
    return 3;
}

fn record_case_states(data: u8[>..]&, prev: ProjectedState&, tc: TraceCase, next: ProjectedState) {
    prev.emit_via = tc.emit_via;
    prev.emit_xff = tc.emit_xff;
    prev.preserve_xfp = tc.preserve_xfp;
    prev.proxy_protocol = tc.proxy_protocol;
    let cfg_act = str("{\"name\":\"configure\",\"args\":[", tc.emit_via, ",", tc.emit_xff, ",",
        tc.preserve_xfp, ",", tc.proxy_protocol, "]}");
    data.append(str(tc.label, "-cfg\t", cfg_act, "\t", json_state(prev), "\n"));
    let fwd_act = str("{\"name\":\"forward_request\",\"args\":[", tc.tls, ",", tc.http_ver, ",",
        tc.src_family, ",", tc.dst_family, ",", tc.has_in_xfp, ",", tc.peer_cached, ",",
        tc.local_cached, "]}");
    data.append(str(tc.label, "\t", fwd_act, "\t", json_state(next), "\n"));
    prev = next;
}

const SPOOFED_XFP_HEADERS: silly::HeaderView[1] = [silly::HeaderView {
        name: "X-Forwarded-Proto",
        value: "spoofed",
    }];

fn build_trace_request(tc: TraceCase, src: silly::PeerAddress, dst: silly::PeerAddress) -> silly::Request {
    let version = match tc.http_ver {
        0 => silly::HttpVersion.Http10,
        2 => silly::HttpVersion.Http2,
        _ => silly::HttpVersion.Http11,
    };
    let in_headers: const silly::HeaderView[:] = if tc.has_in_xfp {
        SPOOFED_XFP_HEADERS
    } else {
        silly::EMPTY_REQUEST_HEADERS
    };
    return silly::Request {
        http_version: version,
        tls: tc.tls,
        host: "proxy.test",
        client_addr: src,
        dst_addr: dst,
        method: "GET",
        target: "/",
        headers: in_headers,
        ..
    };
}

fn trace_case(data: u8[>..]&, prev: ProjectedState&, tc: TraceCase) {
    let src = make_addr(tc.src_family, true);
    let dst = make_addr(tc.dst_family, false);
    let req = build_trace_request(tc, src, dst);
    let fwd = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
            emit_via_header: tc.emit_via,
            emit_x_forwarded_headers: tc.emit_xff,
            preserve_x_forwarded_proto: tc.preserve_xfp,
            client_addr: src,
            ..
        });
    assert(fwd.error == silly_client::ClientError.None);
    let has_via, _ = header_value(fwd, "Via");
    let has_xff, _ = header_value(fwd, "X-Forwarded-For");
    let pp_line: u8[..112] = if tc.proxy_protocol {
        silly_client::format_proxy_v1_header(src, dst)
    } else {
        []
    };
    let peer_calls: i64 = if (tc.emit_xff || tc.proxy_protocol) && !tc.peer_cached {
        1
    } else {
        0
    };
    let local_calls: i64 = if tc.proxy_protocol && !tc.local_cached {
        1
    } else {
        0
    };
    let next = ProjectedState {
        emit_via: tc.emit_via,
        emit_xff: tc.emit_xff,
        preserve_xfp: tc.preserve_xfp,
        proxy_protocol: tc.proxy_protocol,
        tls: tc.tls,
        http_ver: tc.http_ver,
        src_family: tc.src_family,
        dst_family: tc.dst_family,
        has_in_xfp: tc.has_in_xfp,
        via_emitted: has_via,
        xff_emitted: has_xff,
        xff_has_peer: has_xff,
        xfp_out: forward_xfp_code(fwd),
        pp_line_kind: pp_kind_code(pp_line),
        conn_reused: false,
        fresh_connect: tc.proxy_protocol,
        forbid_reuse: tc.proxy_protocol,
        peer_syscalls: peer_calls,
        local_syscalls: local_calls,
    };
    record_case_states(data, prev, tc, next);
}
