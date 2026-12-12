namespace h1_pipelined_upgrade_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

struct UpstreamPort {
    port: i32,
}

struct UpstreamDone {
    ok: bool,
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

fn read_exact(fd: silly_transport::Descriptor, dst: u8[:]) {
    var offset: i64 = 0;
    while offset < dst.len {
        let res = silly_transport::read(fd, dst[offset..]);
        if res.status == silly_transport::IoStatus.Ready {
            assert(res.count > 0);
            offset += res.count;
            continue;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
}

fn read_101_and_tail(client: silly_transport::Descriptor, tail: u8[>..]&) -> u8[>..] {
    var head: u8[>..] = [];
    var buf: u8[512] = [0; 512];
    var end: i64 = -1;
    while end < 0 {
        let res = silly_transport::read(client, buf);
        if res.status == silly_transport::IoStatus.Ready {
            head.append(buf[..res.count]);
            end = find(head, "\r\n\r\n");
            continue;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [client.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    if end + 4 < head.len {
        tail.append(head[end + 4..]);
    }
    var only_head: u8[>..] = [];
    only_head.append(head[..end + 4]);
    return only_head;
}

fn ws_upgrade_handler(ctx: Context&) {
    let port_msg, present = qpoll<UpstreamPort>();
    assert(present);
    assert(qput(port_msg));
    let upstream = connect_ready(port_msg.port);
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::add_header(ctx.response, "Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        == silly::ResponseError.None);
    assert(silly::accept_tunnel(ctx, upstream, 101) == silly::ResponseError.None);
}

enum WsAction {
    Upgrade,
}

fn handle_ws(ctx: Context&, action: WsAction) {
    ws_upgrade_handler(ctx);
}

thread_fn run_upstream_thread(listener_fd: i32) {
    let listener = silly_transport::Descriptor {
        fd: listener_fd,
    };
    var accepted = silly_transport::accept(listener);
    if accepted.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [listener.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
        accepted = silly_transport::accept(listener);
    }
    assert(accepted.status == silly_transport::IoStatus.Ready);

    // Expect exact masked WebSocket ping frame: FIN+Ping(0x89), MASK+len4(0x84), key(12,34,56,78), masked "ping"
    const expected_ping: u8[10] = [0x89, 0x84, 0x12, 0x34, 0x56, 0x78, 0x62, 0x5d, 0x38, 0x1f];
    var got: u8[10] = [0; 10];
    read_exact(accepted.descriptor, got);
    for i in 10 {
        assert(got[i] == expected_ping[i]);
    }

    // Reply with unmasked WebSocket pong frame: FIN+Pong(0x8a), len4(0x04), "pong"
    const pong: u8[6] = [0x8a, 0x04, 'p', 'o', 'n', 'g'];
    write_all(accepted.descriptor, pong);
    silly_transport::close(accepted.descriptor);
    assert(qput(UpstreamDone {
            ok: true,
        }));
}

thread_fn run_server_thread(listener_fd: i32, wake_fd: i32) {
    var entries: silly::RouteEntry<WsAction>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<WsAction> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    silly::get(router, "/ws", WsAction.Upgrade);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let options = silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "h1-pipelined-upgrade-test",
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
            enabled: true,
            max_tunnels: 4,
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
    let res = silly::run_prepared_server(options, listener, wake, plan, handle_ws);
    assert(qput(ServerStopped {
            ok: res.ok,
        }));
}

fn test_wire_plan_101_and_connect() {
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var body: u8[>..] = [];
    var accept = silly::TunnelAccept {
        selected: true,
        status: 101,
        ..
    };
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: headers,
        output: body,
        phase: silly::ResponsePhase.Prepared,
        status: 101,
        tunnel_accept: accept,
        ..
    };
    let p101 = silly::plan_response_wire(resp, silly::ResponseWireOptions {
            request_method: "GET",
            ..
        });
    assert(p101.error == silly::ResponseError.None);
    assert(p101.framing == silly::ResponseFraming.None);
    assert(p101.content_length == -1);
    assert(!p101.trailers);
    assert(!p101.close);

    // Without tunnel_accept.selected, 101 must be rejected
    accept.selected = false;
    let p101_bad = silly::plan_response_wire(resp, silly::ResponseWireOptions {
            request_method: "GET",
            ..
        });
    assert(p101_bad.error == silly::ResponseError.InvalidStatus);

    // CONNECT 200 with tunnel_accept.selected = true
    resp.status = 200;
    accept.status = 200;
    accept.selected = true;
    let pconn = silly::plan_response_wire(resp, silly::ResponseWireOptions {
            request_method: "CONNECT",
            ..
        });
    assert(pconn.error == silly::ResponseError.None);
    assert(pconn.framing == silly::ResponseFraming.None);
    assert(pconn.content_length == -1);
    assert(!pconn.trailers);
    assert(!pconn.close);
}

fn test_pipelined_ws_upgrade() {
    let up_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(up_listener.status == silly_transport::IoStatus.Ready);
    let up_port = silly_transport::local_port(up_listener.descriptor).count as i32;
    assert(qput(UpstreamPort {
            port: up_port,
        }));
    let up_thread = thread_spawn(run_upstream_thread, up_listener.descriptor.fd);

    let listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let srv_thread = thread_spawn(run_server_thread, listener.descriptor.fd, wake.reader.fd);

    let client = connect_ready(port);
    // Send HTTP/1 Upgrade + masked WebSocket ping frame in one write
    var packet: u8[>..] = [];
    packet.append("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    const ping: u8[10] = [0x89, 0x84, 0x12, 0x34, 0x56, 0x78, 0x62, 0x5d, 0x38, 0x1f];
    packet.append(ping);
    write_all(client, packet);

    var tail: u8[>..] = [];
    let head = read_101_and_tail(client, tail);
    assert(find(head, "HTTP/1.1 101 Switching Protocols\r\n") == 0);
    assert(find(head, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") >= 0);
    assert(find(head, "Content-Length:") < 0);
    assert(find(head, "Transfer-Encoding:") < 0);
    assert(find(head, "Connection: close") < 0);

    while tail.len < 6 {
        var extra: u8[64] = [0; 64];
        let res = silly_transport::read(client, extra);
        if res.status == silly_transport::IoStatus.Ready {
            assert(res.count > 0);
            tail.append(extra[..res.count]);
        } else {
            assert(res.status == silly_transport::IoStatus.WouldBlock
                || res.status == silly_transport::IoStatus.Interrupted);
            var fds: i32[1] = [client.fd];
            const interests: i32[1] = [silly_transport::READ];
            var events: i32[1] = [0];
            assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
        }
    }
    const expected_pong: u8[6] = [0x8a, 0x04, 'p', 'o', 'n', 'g'];
    assert(tail.len == 6);
    for i in 6 {
        assert(tail[i] == expected_pong[i]);
    }
    let _ = silly_transport::close(client);

    assert(thread_wait(up_thread));
    let up_done, up_ok = qpoll<UpstreamDone>();
    assert(up_ok && up_done.ok);

    const wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv_thread));
    let srv_done, srv_ok = qpoll<ServerStopped>();
    assert(srv_ok && srv_done.ok);
    let _, _ = qpoll<UpstreamPort>();
    let _ = silly_transport::close(up_listener.descriptor);
}

fn run() {
    qlimit<UpstreamPort>(1);
    qlimit<UpstreamDone>(1);
    qlimit<ServerStopped>(1);
    test_wire_plan_101_and_connect();
    test_pipelined_ws_upgrade();
    print("h1 pipelined upgrade tests passed");
}

fn::main() {
    h1_pipelined_upgrade_test::run();
}
