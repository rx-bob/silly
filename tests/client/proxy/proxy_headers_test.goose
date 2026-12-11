namespace proxy_headers_test;

import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../../";

import std;

import client.header_forwarding;
import client.proxy_target;

fn requests() {
    let fields = [silly::HeaderView {
            name: "Connection",
            value: "X-Hop, authorization"
        },
        silly::HeaderView {
            name: "X-Hop",
            value: "discard"
        },
        silly::HeaderView {
            name: "Authorization",
            value: "secret"
        },
        silly::HeaderView {
            name: "Host",
            value: "incoming"
        },
        silly::HeaderView {
            name: "X-Test",
            value: "old"
        },
        silly::HeaderView {
            name: "Content-Length",
            value: "4"
        }];
    let request = silly::Request {
        method: "POST",
        target: "/",
        headers: fields,
        ..
    };
    let overrides = [silly_client::RequestHeader {
            name: "X-Test",
            value: "first"
        },
        silly_client::RequestHeader {
            name: "X-Test",
            value: "second"
        }];
    var result = silly_client::forward_request_headers(request, overrides);
    assert(result.error == silly_client::ClientError.None);
    assert(result.fields.len == 2);
    assert(silly_client::forward_header(result, 0).value == "first");
    assert(silly_client::forward_header(result, 1).value == "second");
    result = silly_client::forward_request_headers(request, [], silly_client::ForwardPolicy {
            authorization: silly_client::ProxyAuthorization.Incoming,
            host: silly_client::ProxyHost.Incoming,
            ..
        });
    assert(result.fields.len == 2);
    assert(silly_client::forward_header(result, 0).name == "Host");
    result = silly_client::forward_request_headers(request, [], silly_client::ForwardPolicy {
            authorization: silly_client::ProxyAuthorization.Override,
            authorization_value: "Bearer supplied",
            host: silly_client::ProxyHost.Override,
            host_value: "upstream",
            ..
        });
    assert(result.fields.len == 3);
    assert(silly_client::forward_header(result, 1).value == "Bearer supplied");
    assert(silly_client::forward_header(result, 2).value == "upstream");
}

fn responses() {
    var response = silly_client::parse_client_response(
        str("HTTP/1.1 200 OK\r\nConnection: X-Hop\r\nX-Hop: no\r\nContent-Length: 2\r\n",
        "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Encoding: gzip\r\n\r\n"), 200);
    var result = silly_client::forward_response_headers(response);
    assert(result.error == silly_client::ClientError.None);
    assert(result.fields.len == 3);
    assert(!result.connection_close);
    assert(silly_client::forward_header(result, 0).value == "a=1");
    assert(silly_client::forward_header(result, 1).value == "b=2");
    assert(silly_client::forward_header(result, 2).value == "gzip");
    response.fields[0].name_start = -1;
    assert(silly_client::forward_response_headers(response).error == silly_client::ClientError.Invalid);
}

fn close_tokens() {
    var response = silly_client::parse_client_response(
        "HTTP/1.1 204 No Content\r\nConnection: x-close, keep-alive\r\nconnection: x-hop, \tClOsE \t\r\nX-Hop: hidden\r\nX-Safe: yes\r\n\r\n", 204);
    let forwarded = silly_client::forward_response_headers(response);
    assert(forwarded.error == silly_client::ClientError.None);
    assert(forwarded.connection_close);
    assert(forwarded.fields.len == 1);
    response = silly_client::parse_client_response(
        "HTTP/1.1 200 OK\r\nConnection: x-close, close-enough\r\nContent-Length: 0\r\n\r\n", 200);
    assert(!silly_client::forward_response_headers(response).connection_close);
}

fn invalid_and_limits() {
    var value: u8[>..] = [];
    value.resize(4097, 'a');
    let fields = [silly::HeaderView {
            name: "Connection",
            value: value
        }];
    let request = silly::Request {
        method: "GET",
        target: "/",
        headers: fields,
        ..
    };
    assert(silly_client::forward_request_headers(request, []).error == silly_client::ClientError.Limit);
    let bad_fields = [silly::HeaderView {
            name: "Connection",
            value: "x, bad name"
        }];
    let bad = silly::Request {
        method: "GET",
        target: "/",
        headers: bad_fields,
        ..
    };
    assert(silly_client::forward_request_headers(bad, []).error == silly_client::ClientError.Invalid);
    let empty = silly::Request {
        method: "GET",
        target: "/",
        ..
    };
    let overrides = [silly_client::RequestHeader {
            name: "Content-Length",
            value: "1"
        }];
    assert(silly_client::forward_request_headers(empty, overrides).error == silly_client::ClientError.Invalid);
}

fn targets() {
    var output: u8[>..] = [];
    assert(silly_client::proxy_target(output, "https://example.test/base/", "/path", "x=1&x=2")
        == silly_client::ClientError.None);
    assert(output == "https://example.test/base/path?x=1&x=2");
    output.clear();
    assert(silly_client::proxy_target(output, "http://", "/path") == silly_client::ClientError.Invalid);
    assert(output.len == 0);
    assert(silly_client::proxy_target(output, "http://example.test", "/path", "a=\r\n")
        == silly_client::ClientError.Invalid);
    assert(output.len == 0);
}

fn find_forward_header(out: silly_client::ForwardHeaders&, name: u8[:]) -> bool, const u8[:] {
    for i in out.fields.len {
        let h = silly_client::forward_header(out, i);
        if h.name == name {
            return true, h.value;
        }
    }
    return false, "";
}

fn forwarding_via_and_xff() {
    var peer = silly::PeerAddress {
        family: silly::PeerFamily.Ipv4,
        origin: silly::PeerOrigin.OsPeer,
    };
    peer.text.append("203.0.113.9");
    let headers = [silly::HeaderView {
            name: "Via",
            value: "1.0 a"
        },
        silly::HeaderView {
            name: "via",
            value: "1.1 b"
        },
        silly::HeaderView {
            name: "X-Forwarded-For",
            value: "198.51.100.1"
        }];
    let req = silly::Request {
        http_version: silly::HttpVersion.Http2,
        tls: true,
        host: "edge.test:8443",
        client_addr: peer,
        method: "GET",
        target: "/",
        headers: headers,
        ..
    };
    let res = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
            emit_via_header: true,
            emit_x_forwarded_headers: true,
            preserve_x_forwarded_proto: false,
            ..
        });
    assert(res.error == silly_client::ClientError.None);
    let has_via, via_val = find_forward_header(res, "Via");
    assert(has_via);
    assert(via_val == "1.0 a, 1.1 b, 2 edge.test:8443");
    let has_xff, xff_val = find_forward_header(res, "X-Forwarded-For");
    assert(has_xff);
    assert(xff_val == "198.51.100.1, 203.0.113.9");
    let has_xfp, xfp_val = find_forward_header(res, "X-Forwarded-Proto");
    assert(has_xfp);
    assert(xfp_val == "https");
}

fn forwarding_unix_peer_omits_xff() {
    var unix_peer = silly::PeerAddress {
        family: silly::PeerFamily.Unix,
        origin: silly::PeerOrigin.OsPeer,
    };
    let unix_req = silly::Request {
        http_version: silly::HttpVersion.Http10,
        client_addr: unix_peer,
        method: "GET",
        target: "/",
        ..
    };
    let unix_res = silly_client::forward_request_headers(unix_req, [], silly_client::ForwardPolicy {
            emit_via_header: true,
            emit_x_forwarded_headers: true,
            preserve_x_forwarded_proto: false,
            ..
        });
    let u_via_ok, u_via = find_forward_header(unix_res, "Via");
    assert(u_via_ok);
    assert(u_via == "1.0 -");
    let u_xff_ok, _ = find_forward_header(unix_res, "X-Forwarded-For");
    assert(!u_xff_ok);
    let u_xfp_ok, u_xfp = find_forward_header(unix_res, "X-Forwarded-Proto");
    assert(u_xfp_ok);
    assert(u_xfp == "http");
}

fn forwarding_xfp_matrix_and_limits() {
    let xfp_headers = [silly::HeaderView {
            name: "X-Forwarded-Proto",
            value: "https"
        }];
    let req = silly::Request {
        tls: false,
        method: "GET",
        target: "/",
        headers: xfp_headers,
        ..
    };
    let c1 = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
            emit_x_forwarded_headers: false,
            preserve_x_forwarded_proto: true,
            ..
        });
    let c1_ok, c1_val = find_forward_header(c1, "X-Forwarded-Proto");
    assert(c1_ok);
    assert(c1_val == "https");

    let c2 = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
            emit_x_forwarded_headers: false,
            preserve_x_forwarded_proto: false,
            ..
        });
    let c2_ok, _ = find_forward_header(c2, "X-Forwarded-Proto");
    assert(!c2_ok);

    let c3 = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
            emit_x_forwarded_headers: true,
            preserve_x_forwarded_proto: true,
            ..
        });
    let c3_ok, c3_val = find_forward_header(c3, "X-Forwarded-Proto");
    assert(c3_ok);
    assert(c3_val == "https");

    let c4 = silly_client::forward_request_headers(req, [], silly_client::ForwardPolicy {
            emit_x_forwarded_headers: true,
            preserve_x_forwarded_proto: false,
            ..
        });
    let c4_ok, c4_val = find_forward_header(c4, "X-Forwarded-Proto");
    assert(c4_ok);
    assert(c4_val == "http");

    var long_via: u8[>..] = [];
    long_via.resize(4095, 'x');
    let ov_headers = [silly::HeaderView {
            name: "Via",
            value: long_via
        }];
    let overflow_req = silly::Request {
        host: "h",
        method: "GET",
        target: "/",
        headers: ov_headers,
        ..
    };
    let ov = silly_client::forward_request_headers(overflow_req, [], silly_client::ForwardPolicy {
            emit_via_header: true,
            ..
        });
    assert(ov.error == silly_client::ClientError.Limit);
}

fn::main() {
    proxy_headers_test::requests();
    proxy_headers_test::responses();
    proxy_headers_test::close_tokens();
    proxy_headers_test::invalid_and_limits();
    proxy_headers_test::targets();
    proxy_headers_test::forwarding_via_and_xff();
    proxy_headers_test::forwarding_unix_peer_omits_xff();
    proxy_headers_test::forwarding_xfp_matrix_and_limits();
    print("proxy header policies, hop filtering and target composition passed");
}
