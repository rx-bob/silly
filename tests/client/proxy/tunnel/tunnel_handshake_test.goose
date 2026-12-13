namespace tunnel_handshake_test;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../../";

import std;

import client.header_forwarding;
import client.proxy_types;
import client.tunnel.dial;
import client.tunnel.handshake;
import client.tunnel.types;
import client.tunnel.ws_crypto;

fn contains_str(haystack: const u8[:], needle: const u8[:]) -> bool {
    return find(haystack, needle) >= 0;
}

fn test_rfc6455_accept_vector() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let accept = silly_client::ws_compute_accept(key);
    assert(accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert(silly_client::ws_verify_accept(key, accept));
    assert(!silly_client::ws_verify_accept(key, "wrong-accept-value=========="));
    assert(!silly_client::ws_verify_accept("", accept));
    let syn = silly_client::ws_synthesize_key(42);
    assert(syn.len == 24);
    assert(syn[22] == '=');
    assert(syn[23] == '=');
    let syn_accept = silly_client::ws_compute_accept(syn);
    assert(silly_client::ws_verify_accept(syn, syn_accept));
}

fn assert_h1_ws_output(out: const u8[:]) {
    assert(contains_str(out, "GET /chat?room=1 HTTP/1.1\r\n"));
    assert(contains_str(out, "Host: public.example\r\n"));
    assert(contains_str(out, "Connection: Upgrade\r\n"));
    assert(contains_str(out, "Upgrade: websocket\r\n"));
    assert(contains_str(out, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
    assert(contains_str(out, "Via: 1.1 public.example\r\n"));
    assert(contains_str(out, "X-Forwarded-For: 192.0.2.10\r\n"));
    assert(contains_str(out, "X-Forwarded-Proto: http\r\n"));
    assert(contains_str(out, "X-App-Header: kept\r\n"));
    assert(!contains_str(out, "X-Custom-Hop"));
    assert(!contains_str(out, "Keep-Alive"));
    assert(!contains_str(out, "TE:"));
    assert(!contains_str(out, "Expect:"));
}

fn build_h1_ws_test_headers() -> silly::HeaderView[10] {
    return [
        silly::HeaderView {
            name: "Host",
            value: "public.example"
        },
        silly::HeaderView {
            name: "Connection",
            value: "keep-alive, Upgrade, X-Custom-Hop"
        },
        silly::HeaderView {
            name: "Upgrade",
            value: "websocket"
        },
        silly::HeaderView {
            name: "Sec-WebSocket-Key",
            value: "dGhlIHNhbXBsZSBub25jZQ=="
        },
        silly::HeaderView {
            name: "Sec-WebSocket-Version",
            value: "13"
        },
        silly::HeaderView {
            name: "X-Custom-Hop",
            value: "drop-me"
        },
        silly::HeaderView {
            name: "Keep-Alive",
            value: "timeout=5"
        },
        silly::HeaderView {
            name: "TE",
            value: "trailers"
        },
        silly::HeaderView {
            name: "Expect",
            value: "100-continue"
        },
        silly::HeaderView {
            name: "X-App-Header",
            value: "kept"
        },
    ];
}

fn test_h1_websocket_formatting_and_hop_filtering() {
    let headers = build_h1_ws_test_headers();
    let req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        method: "GET",
        target: "/chat?room=1",
        headers: headers,
        ..
    };
    assert(silly_client::is_tunnel_request(req));
    assert(silly_client::is_ws_tunnel_request(req));
    let target, ok = silly_client::parse_tunnel_target("http://127.0.0.1:9000", "");
    assert(ok);
    var endpoints = silly::ForwardingEndpoints {
        ..
    };
    endpoints.client_addr.origin = silly::PeerOrigin.OsPeer;
    endpoints.client_addr.family = silly::PeerFamily.Ipv4;
    endpoints.client_addr.text = "192.0.2.10";
    endpoints.client_addr.port = 51234;
    var rules = silly::HeaderRewriteProgram {
        ..
    };
    var ws_key: u8[..32] = [];
    let out, err = silly_client::format_upstream_handshake(req, silly_client::ProxyOptions {
        client: silly_client::Client {
            ..
        },
        host: silly_client::ProxyHost.Incoming,
        emit_via_header: true,
        emit_x_forwarded_headers: true,
        ..
    }, target, endpoints, rules, ws_key);
    assert(err == silly_client::ClientError.None);
    assert(ws_key == "dGhlIHNhbXBsZSBub25jZQ==");
    assert_h1_ws_output(out);
}

fn test_h2_extended_connect_translation() {
    let headers = [
        silly::HeaderView {
            name: "host",
            value: "h2.example"
        },
        silly::HeaderView {
            name: "sec-websocket-protocol",
            value: "chat"
        },
    ];
    let req = silly::Request {
        http_version: silly::HttpVersion.Http2,
        tls: true,
        method: "CONNECT",
        target: "/ws-h2",
        headers: headers,
        ..
    };
    assert(silly_client::is_tunnel_request(req));
    assert(silly_client::is_ws_tunnel_request(req));
    let target, ok = silly_client::parse_tunnel_target("https://127.0.0.1:9443", "");
    assert(ok);
    var endpoints = silly::ForwardingEndpoints {
        ..
    };
    endpoints.client_addr.origin = silly::PeerOrigin.OsPeer;
    endpoints.client_addr.family = silly::PeerFamily.Ipv4;
    endpoints.client_addr.text = "198.51.100.7";
    var ws_key: u8[..32] = [];
    let out, err = silly_client::format_upstream_handshake(req, silly_client::ProxyOptions {
        client: silly_client::Client {
            ..
        },
        emit_via_header: true,
        emit_x_forwarded_headers: true,
        ..
    }, target, endpoints, silly::HeaderRewriteProgram {
        ..
    }, ws_key);
    assert(err == silly_client::ClientError.None);
    assert(ws_key.len == 24);
    assert(contains_str(out, "GET /ws-h2 HTTP/1.1\r\n"));
    assert(contains_str(out, "Host: 127.0.0.1:9443\r\n"));
    assert(contains_str(out, "Connection: Upgrade\r\n"));
    assert(contains_str(out, "Upgrade: websocket\r\n"));
    assert(contains_str(out, "Sec-WebSocket-Key: "));
    assert(contains_str(out, "Sec-WebSocket-Version: 13\r\n"));
    assert(contains_str(out, "X-Forwarded-Proto: https\r\n"));
}

fn test_connect_formatting() {
    let headers = [
        silly::HeaderView {
            name: "Host",
            value: "tunnel.target:443"
        },
        silly::HeaderView {
            name: "Content-Length",
            value: "0"
        },
        silly::HeaderView {
            name: "Expect",
            value: "100-continue"
        },
        silly::HeaderView {
            name: "Proxy-Connection",
            value: "keep-alive"
        },
        silly::HeaderView {
            name: "User-Agent",
            value: "silly-test"
        },
    ];
    let req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        method: "CONNECT",
        target: "tunnel.target:443",
        headers: headers,
        ..
    };
    assert(silly_client::is_tunnel_request(req));
    assert(!silly_client::is_ws_tunnel_request(req));
    let target, ok = silly_client::parse_tunnel_target("http://127.0.0.1:3128", "");
    assert(ok);
    var endpoints = silly::ForwardingEndpoints {
        ..
    };
    var ws_key: u8[..32] = [];
    let out, err = silly_client::format_upstream_handshake(req, silly_client::ProxyOptions {
        client: silly_client::Client {
            ..
        },
        emit_via_header: true,
        emit_x_forwarded_headers: false,
        ..
    }, target, endpoints, silly::HeaderRewriteProgram {
        ..
    }, ws_key);
    assert(err == silly_client::ClientError.None);
    assert(ws_key.len == 0);
    assert(contains_str(out, "CONNECT tunnel.target:443 HTTP/1.1\r\n"));
    assert(contains_str(out, "Host: tunnel.target:443\r\n"));
    assert(contains_str(out, "User-Agent: silly-test\r\n"));
    assert(!contains_str(out, "Content-Length"));
    assert(!contains_str(out, "Expect:"));
    assert(!contains_str(out, "Proxy-Connection"));
}

fn::main() {
    tunnel_handshake_test::test_rfc6455_accept_vector();
    tunnel_handshake_test::test_h1_websocket_formatting_and_hop_filtering();
    tunnel_handshake_test::test_h2_extended_connect_translation();
    tunnel_handshake_test::test_connect_formatting();
}
