namespace connect_route_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

enum RouteAction {
    Connect,
    Proxy,
}

struct UpstreamPort {
    port: i32,
}

struct ServerStopped {
    ok: bool,
}

fn connect_ready(port: i32) -> silly_transport::Descriptor {
    var client = silly_transport::connect("127.0.0.1", port);
    if client.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [client.descriptor.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let ready = silly_transport::poll(fds, interests, events, 2000);
        assert(ready.status == silly_transport::IoStatus.Ready);
        assert(silly_transport::finish_connect(client.descriptor).status == silly_transport::IoStatus.Ready);
        return client.descriptor;
    }
    assert(client.status == silly_transport::IoStatus.Ready);
    return client.descriptor;
}

fn write_all(fd: silly_transport::Descriptor, data: u8[:]) {
    var offset: i64 = 0;
    while offset < data.len {
        let res = silly_transport::write_parts(fd, data[offset..], silly::EMPTY_TUNNEL_RING);
        if res.status == silly_transport::IoStatus.Ready {
            offset += res.count;
            continue;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
}

fn read_head(client: silly_transport::Descriptor) -> u8[>..] {
    var out: u8[>..] = [];
    var buf: u8[512] = [0; 512];
    while find(out, "\r\n\r\n") < 0 {
        let res = silly_transport::read(client, buf);
        if res.status == silly_transport::IoStatus.Ready {
            out.append(buf[..res.count]);
            continue;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [client.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    return out;
}

fn test_route_matching() {
    // 1. Prefix "/" without allow_connect => 405 MethodNotAllowed
    var e1: silly::RouteEntry<RouteAction>[>..] = [];
    var s1: silly::RouteSegment[>..] = [];
    var b1: u8[>..] = [];
    var r1 = silly::Router<RouteAction> {
        entries: e1,
        segments: s1,
        bytes: b1,
        ..
    };
    const proxy_actions: RouteAction[1] = [RouteAction.Proxy];
    silly::prefix(r1, "/", proxy_actions);
    let p1 = silly::prepare(r1);
    assert(p1.issue.error == silly::RouteError.None);
    let m1 = silly::match_route(p1, "CONNECT", "backend.internal:443");
    assert(m1.result == silly::RouteMatchResult.MethodNotAllowed);

    // 2. Prefix "/" with allow_connect => Matched
    var e2: silly::RouteEntry<RouteAction>[>..] = [];
    var s2: silly::RouteSegment[>..] = [];
    var b2: u8[>..] = [];
    var r2 = silly::Router<RouteAction> {
        entries: e2,
        segments: s2,
        bytes: b2,
        ..
    };
    silly::prefix(r2, "/", proxy_actions);
    silly::allow_connect(r2, true);
    let p2 = silly::prepare(r2);
    assert(p2.issue.error == silly::RouteError.None);
    let m2 = silly::match_route(p2, "CONNECT", "backend.internal:443");
    assert(m2.result == silly::RouteMatchResult.Matched);
    assert(p2.entries[m2.route_id].is_prefix);

    // Malformed authority targets => InvalidPath (400)
    assert(silly::match_route(p2, "CONNECT", "backend.internal").result == silly::RouteMatchResult.InvalidPath);
    assert(silly::match_route(p2, "CONNECT", "/path").result == silly::RouteMatchResult.InvalidPath);
    assert(silly::match_route(p2, "CONNECT", "http://backend.internal:443").result == silly::RouteMatchResult.InvalidPath);
    assert(silly::match_route(p2, "CONNECT", "").result == silly::RouteMatchResult.InvalidPath);

    // 3. Explicit router.connect takes precedence over prefix "/"
    var e3: silly::RouteEntry<RouteAction>[>..] = [];
    var s3: silly::RouteSegment[>..] = [];
    var b3: u8[>..] = [];
    var r3 = silly::Router<RouteAction> {
        entries: e3,
        segments: s3,
        bytes: b3,
        ..
    };
    silly::prefix(r3, "/", proxy_actions);
    silly::connect(r3, "/", RouteAction.Connect);
    let p3 = silly::prepare(r3);
    assert(p3.issue.error == silly::RouteError.None);
    let m3 = silly::match_route(p3, "CONNECT", "[::1]:8443");
    assert(m3.result == silly::RouteMatchResult.Matched);
    assert(!p3.entries[m3.route_id].is_prefix);
    assert(p3.entries[m3.route_id].action == RouteAction.Connect);
}

fn connect_proxy_handler(ctx: Context&) {
    let port_msg, present = qpoll<UpstreamPort>();
    assert(present);
    assert(qput(port_msg));
    let upstream = connect_ready(port_msg.port);
    assert(silly::accept_tunnel(ctx, upstream, 200) == silly::ResponseError.None);
}

fn disabled_handler(ctx: Context&) {
    if silly::begin_response(ctx.response, 200) == silly::ResponseError.None {
        silly::prepare_response(ctx.response);
    }
}

fn handle_action(ctx: Context&, action: RouteAction) {
    match action {
        Connect => connect_proxy_handler(ctx),
        Proxy => {
            if ctx.request.method == "CONNECT" {
                connect_proxy_handler(ctx);
            } else {
                disabled_handler(ctx);
            }
        },
    }
}

thread_fn run_server_thread(listener_fd: i32, wake_fd: i32, tunnel_enabled: bool) {
    var entries: silly::RouteEntry<RouteAction>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<RouteAction> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    const actions: RouteAction[1] = [RouteAction.Proxy];
    silly::prefix(router, "/", actions);
    silly::allow_connect(router, tunnel_enabled);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let options = silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "connect-route-test",
            ..
        },
        port: 0,
        limits: silly::Limits {
            head_bytes_max: 4096,
            body_bytes_max: 4096,
            output_bytes_max: 4096,
            ..
        },
        connections_max: 8,
        buffer_bytes_max: 16 * 1024 * 1024,
        work_bytes_per_turn: 4096,
        accepts_per_turn: 4,
        poll_timeout_ms: 10,
        tunnel: silly::TunnelOptions {
            enabled: tunnel_enabled,
            max_tunnels: if tunnel_enabled {
                4
            } else {
                0
            },
            io_timeout_ms: 5000,
        },
        ..
    };
    let listener = silly_transport::Descriptor {
        fd: listener_fd,
    };
    let wake = silly_transport::Descriptor {
        fd: wake_fd,
    };
    let res = silly::run_prepared_server(options, listener, wake, plan, handle_action);
    assert(qput(ServerStopped {
            ok: res.ok,
        }));
}

fn test_wire_connect_enabled() {
    let up_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(up_listener.status == silly_transport::IoStatus.Ready);
    let up_port = silly_transport::local_port(up_listener.descriptor).count as i32;
    assert(qput(UpstreamPort {
            port: up_port,
        }));

    let listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let srv = thread_spawn(run_server_thread, listener.descriptor.fd, wake.reader.fd, true);

    // 1. Valid CONNECT matches "/" proxy route -> 200 OK without Content-Length / Transfer-Encoding / Connection: close
    let c1 = connect_ready(port);
    write_all(c1, "CONNECT backend.internal:443 HTTP/1.1\r\nHost: backend.internal:443\r\n\r\n");
    let head1 = read_head(c1);
    assert(find(head1, "HTTP/1.1 200 OK\r\n") == 0);
    assert(find(head1, "Content-Length:") < 0);
    assert(find(head1, "Transfer-Encoding:") < 0);
    assert(find(head1, "Connection: close") < 0);
    let _ = silly_transport::close(c1);

    // 2. CONNECT with Content-Length: 5 -> 400 Bad Request
    let c2 = connect_ready(port);
    write_all(c2, "CONNECT backend.internal:443 HTTP/1.1\r\nHost: backend.internal:443\r\nContent-Length: 5\r\n\r\nhello");
    let head2 = read_head(c2);
    assert(find(head2, "HTTP/1.1 400 Bad Request\r\n") == 0);
    let _ = silly_transport::close(c2);

    // 3. CONNECT with Transfer-Encoding: chunked -> 400 Bad Request
    let c3 = connect_ready(port);
    write_all(c3, "CONNECT backend.internal:443 HTTP/1.1\r\nHost: backend.internal:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    let head3 = read_head(c3);
    assert(find(head3, "HTTP/1.1 400 Bad Request\r\n") == 0);
    let _ = silly_transport::close(c3);

    // 4. CONNECT with malformed authority (missing port) -> 400 Bad Request
    let c4 = connect_ready(port);
    write_all(c4, "CONNECT backend.internal HTTP/1.1\r\nHost: backend.internal\r\n\r\n");
    let head4 = read_head(c4);
    assert(find(head4, "HTTP/1.1 400 Bad Request\r\n") == 0);
    let _ = silly_transport::close(c4);

    const wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv));
    let stopped, ok = qpoll<ServerStopped>();
    assert(ok && stopped.ok);
    let _, _ = qpoll<UpstreamPort>();
    let _ = silly_transport::close(up_listener.descriptor);
}

fn test_wire_connect_disabled() {
    let listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let srv = thread_spawn(run_server_thread, listener.descriptor.fd, wake.reader.fd, false);

    let client = connect_ready(port);
    write_all(client, "CONNECT backend.internal:443 HTTP/1.1\r\nHost: backend.internal:443\r\n\r\n");
    let head = read_head(client);
    assert(find(head, "HTTP/1.1 405 Method Not Allowed\r\n") == 0);
    assert(find(head, "Connection: close\r\n") >= 0);
    let _ = silly_transport::close(client);

    const wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv));
    let stopped, ok = qpoll<ServerStopped>();
    assert(ok && stopped.ok);
}

fn run() {
    qlimit<UpstreamPort>(1);
    qlimit<ServerStopped>(1);
    test_route_matching();
    test_wire_connect_enabled();
    test_wire_connect_disabled();
    print("connect route tests passed");
}

fn::main() {
    connect_route_test::run();
}
