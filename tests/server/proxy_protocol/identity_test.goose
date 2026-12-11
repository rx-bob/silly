namespace proxy_protocol_identity_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import os;
import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

enum IdentityRoute {
    Home,
}

fn bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if a[i] != b[i] {
            return false;
        }
    }
    return true;
}

fn handle(ctx: Context&, route: IdentityRoute) {
    let body = str(ctx.client_ip(), "|", ctx.actual_peer_ip(), "|",
        if ctx.client_addr().origin == silly::PeerOrigin.ProxyV1 {
            "v1"
        } else if ctx.client_addr().origin == silly::PeerOrigin.ProxyV2 {
            "v2"
        } else if ctx.client_addr().origin == silly::PeerOrigin.OsPeer {
            "os"
        } else {
            "none"
        });
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, body) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

let ACCESS_LOG_PATH = "/tmp/silly_proxy_identity_access.log";

thread_fn run_identity_server(listener_fd: i32, wake_fd: i32, proxy_on: bool) {
    var entries: silly::RouteEntry<IdentityRoute>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<IdentityRoute> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.access_log(silly::AccessLog {
            path: ACCESS_LOG_PATH,
            format: "%h %m %s %b",
            has_format: true,
        });
    router.get("/", IdentityRoute.Home);
    let _c = silly::compile_access_log_formats(router);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var options = silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "proxy-identity-fixture",
            ..
        },
        port: 0,
        limits: silly::Limits {
            body_bytes_max: 0,
            output_bytes_max: 64 * 1024,
            ..
        },
        connections_max: 4,
        buffer_bytes_max: 32 * 1024 * 1024,
        work_bytes_per_turn: 4096,
        accepts_per_turn: 4,
        handshake_timeout_ms: 500,
        handshakes_max: 4,
        poll_timeout_ms: 10,
        ..
    };
    silly::configure_listener(options, 0, silly::ListenerConfig {
            protocols: silly::ListenerProtocols.Http1,
            proxy_protocol: proxy_on,
            ..
        });
    let res = silly::run_prepared_server(options, silly_transport::Descriptor {
            fd: listener_fd
        },
        silly_transport::Descriptor {
            fd: wake_fd
        }, plan, handle);
    assert(res.ok);
}

fn connect_loopback(port: i32) -> silly_transport::Descriptor {
    let conn = silly_transport::connect("127.0.0.1", port);
    var sock = conn.descriptor;
    if conn.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _p = silly_transport::poll(fds, interests, events, 1000);
        let _f = silly_transport::finish_connect(sock);
    }
    return sock;
}

fn send_and_read(port: i32, payload: const u8[:]) -> u8[>..] {
    var sock = connect_loopback(port);
    var sent: i64 = 0;
    while sent < payload.len {
        let w = silly_transport::write_parts(sock, payload[sent..], "");
        if w.status == silly_transport::IoStatus.Ready {
            sent += w.count;
            continue;
        }
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _p = silly_transport::poll(fds, interests, events, 1000);
    }
    var out: u8[>..] = [];
    var buf: u8[1024] = [0; 1024];
    for attempt in 40 {
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let p = silly_transport::poll(fds, interests, events, 200);
        if p.status == silly_transport::IoStatus.Ready && p.count > 0 {
            let r = silly_transport::read(sock, buf);
            if r.status == silly_transport::IoStatus.Closed {
                break;
            }
            if r.status == silly_transport::IoStatus.Ready {
                out.append(buf[..r.count]);
            }
        }
    }
    let _c = silly_transport::close(sock);
    return out;
}

fn contains_bytes(haystack: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 {
        return true;
    }
    if haystack.len < needle.len {
        return false;
    }
    for start in haystack.len - needle.len + 1 {
        if bytes_eq(haystack[start..start + needle.len], needle) {
            return true;
        }
    }
    return false;
}

fn test_identities_and_access_log() {
    let log_path = ACCESS_LOG_PATH;
    if file_exists(log_path) {
        let _d = delete_file(log_path);
    }
    var listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    var wake = silly_transport::wake_pair();
    let t = thread_spawn(run_identity_server, listener.descriptor.fd, wake.reader.fd, true);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    let r1 = send_and_read(port,
        "PROXY TCP4 203.0.113.42 127.0.0.1 51515 80\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(contains_bytes(r1, "203.0.113.42|127.0.0.1|v1"));

    let r2 = send_and_read(port,
        "PROXY TCP6 2001:db8::99 ::1 4444 443\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(contains_bytes(r2, "2001:db8::99|127.0.0.1|v1"));

    let r3 = send_and_read(port,
        "PROXY UNKNOWN\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(contains_bytes(r3, "127.0.0.1|127.0.0.1|os"));

    var v2_unix: u8[>..] = [];
    let sig: u8[12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
    v2_unix.append(sig);
    v2_unix.push(0x21);
    v2_unix.push(0x31);
    v2_unix.push(0x00);
    v2_unix.push(216);
    let src_sock = "/tmp/proxy-client.sock";
    for i in 108 {
        v2_unix.push(if i < src_sock.len {
                src_sock[i]
            } else {
                0
            });
    }
    for i in 108 {
        v2_unix.push(0);
    }
    v2_unix.append("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let r4 = send_and_read(port, v2_unix);
    assert(contains_bytes(r4, "|127.0.0.1|v2"));

    let _n = silly_transport::notify(wake.writer);
    assert(thread_wait(t));
    let _cw = silly_transport::close(wake.writer);

    var log_bytes: u8[>..] = [];
    assert(read_file(log_path, log_bytes));
    assert(contains_bytes(log_bytes, "203.0.113.42 GET 200"));
    assert(contains_bytes(log_bytes, "2001:db8::99 GET 200"));
    assert(contains_bytes(log_bytes, "127.0.0.1 GET 200"));
    assert(contains_bytes(log_bytes, "- GET 200"));
    let _del = delete_file(log_path);
}

fn::main() {
    proxy_protocol_identity_test::test_identities_and_access_log();
    print("proxy_protocol identity_test passed");
}
