namespace upstream_headers_test;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.header_forwarding;

fn build_views(fields: silly::HeaderField[:], bytes: u8[:]) -> silly::HeaderView[>..] {
    var views: silly::HeaderView[>..] = [];
    for field in fields {
        views.push(silly::HeaderView {
            name: bytes[field.name_start..field.name_start + field.name_bytes],
            value: bytes[field.value_start..field.value_start + field.value_bytes],
        });
    }
    return views;
}

fn make_request(views: silly::HeaderView[:]) -> silly::Request {
    return silly::Request {
        client_addr: silly::PeerAddress {
            origin: silly::PeerOrigin.OsPeer,
            family: silly::PeerFamily.Ipv4,
            text: "198.51.100.42",
            ..
        },
        http_version: silly::HttpVersion.Http11,
        tls: true,
        method: "GET",
        target: "/v1/items",
        headers: views,
        ..
    };
}

fn dump_headers(fwd: silly_client::ForwardHeaders&) -> u8[>..] {
    var out: u8[>..] = [];
    for index in fwd.fields.len {
        let h = silly_client::forward_header(fwd, index);
        out.append(h.name);
        out.push(':');
        out.append(h.value);
        out.push('\n');
    }
    return out;
}

fn test_protections_and_overrides() {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    let lim = silly::HeaderLimits {
    };
    assert(silly::append_header(fields, bytes, "Host", "api.example.com", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "Authorization", "Bearer secret", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "Connection", "X-Custom-Hop", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "X-Custom-Hop", "drop-me", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "Accept-Encoding", "gzip", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "X-Other", "old", lim) == silly::HeaderResult.Ok);
    let views = build_views(fields, bytes);
    let req = make_request(views);

    // Override targeting Connection-nominated hop fails.
    let bad_ovr: silly_client::RequestHeader[1] = [silly_client::RequestHeader {
        name: "X-Custom-Hop",
        value: "1"
    }];
    assert(silly_client::forward_request_headers(req, bad_ovr).error == silly_client::ClientError.Invalid);

    // Override targeting HTTP2-Settings fails.
    let bad_h2: silly_client::RequestHeader[1] = [silly_client::RequestHeader {
        name: "HTTP2-Settings",
        value: "abc"
    }];
    assert(silly_client::forward_request_headers(req, bad_h2).error == silly_client::ClientError.Invalid);

    // Rule targeting Connection-nominated hop fails.
    var hop_rules = silly::UpstreamHeaderRules {
    };
    hop_rules.set("X-Custom-Hop", "leak");
    let fwd_hop = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
        header_rules: hop_rules.program(),
        ..
    });
    assert(fwd_hop.error == silly_client::ClientError.Invalid);

    // Rule targeting Accept-Encoding under Automatic decoding fails, but Raw succeeds.
    var ae_rules = silly::UpstreamHeaderRules {
    };
    ae_rules.set("Accept-Encoding", "br");
    let fwd_auto = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
        decoding: silly_client::ContentDecoding.Automatic,
        header_rules: ae_rules.program(),
        ..
    });
    assert(fwd_auto.error == silly_client::ClientError.Invalid);

    let fwd_raw = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
        decoding: silly_client::ContentDecoding.Raw,
        header_rules: ae_rules.program(),
        ..
    });
    assert(fwd_raw.error == silly_client::ClientError.None);
}

fn test_unsetunless_and_ordering() {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    let lim = silly::HeaderLimits {
    };
    assert(silly::append_header(fields, bytes, "Host", "api.example.com", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "Authorization", "Bearer tok", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "X-Keep", "1", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "X-Drop", "2", lim) == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "Cookie", "session=s1; Session=s2; locale=en", lim)
        == silly::HeaderResult.Ok);
    assert(silly::append_header(fields, bytes, "Cookie", "session=s3", lim) == silly::HeaderResult.Ok);
    let views = build_views(fields, bytes);
    let req = make_request(views);

    var route_rules = silly::UpstreamHeaderRules {
    };
    route_rules.unset_unless(["X-Keep", "Cookie", "Via", "X-Forwarded-For", "X-Forwarded-Proto", "X-Ovr"]);
    route_rules.unset_cookies(["session"]);

    var opt_rules = silly::UpstreamHeaderRules {
    };
    opt_rules.set("X-Ovr", "from-rule");
    opt_rules.append("Via", "extra-hop");

    let ovr: silly_client::RequestHeader[1] = [silly_client::RequestHeader {
        name: "X-Ovr",
        value: "from-override"
    }];

    // Host=Incoming & Auth=Incoming preserved across UnsetUnless; X-Ovr replaced without duplicate.
    var fwd = silly_client::forward_request_headers(req, ovr, silly_client::ForwardPolicy {
        host: silly_client::ProxyHost.Incoming,
        authorization: silly_client::ProxyAuthorization.Incoming,
        emit_via_header: true,
        emit_x_forwarded_headers: true,
        route_header_rules: route_rules.program(),
        header_rules: opt_rules.program(),
        ..
    });
    assert(fwd.error == silly_client::ClientError.None);
    let text = dump_headers(fwd);
    assert(text == "Host:api.example.com\nAuthorization:Bearer tok\nX-Keep:1\nCookie:Session=s2; locale=en\nVia:1.1 api.example.com, extra-hop\nX-Forwarded-For:198.51.100.42\nX-Forwarded-Proto:https\nx-ovr:from-rule\n");

    // Host=Target & Auth=None keep inbound Host/Authorization absent.
    var fwd_target = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
        host: silly_client::ProxyHost.Target,
        authorization: silly_client::ProxyAuthorization.None,
        route_header_rules: route_rules.program(),
        ..
    });
    assert(fwd_target.error == silly_client::ClientError.None);
    assert(dump_headers(fwd_target) == "X-Keep:1\nCookie:Session=s2; locale=en\n");
}

fn::main() {
    upstream_headers_test::test_protections_and_overrides();
    upstream_headers_test::test_unsetunless_and_ordering();
    print("client proxy upstream headers tests passed");
}
