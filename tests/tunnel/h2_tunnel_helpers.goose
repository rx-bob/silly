namespace h2_tunnel_helpers;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

struct UpstreamListenPort {
    port: i32,
}

struct ServerStop {
    ok: bool,
}

struct UpstreamAccepted {
    fd: i32,
}

struct H2TestFrame {
    kind: u8 = 0,
    flags: u8 = 0,
    stream_id: i64 = 0,
    payload: u8[>..] = [],
}

struct TestHarness {
    us_listener: silly_transport::Descriptor,
    wake_writer: silly_transport::Descriptor,
    srv_thread: i64,
    client: silly_transport::Descriptor,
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

fn write_all(fd: silly_transport::Descriptor, data: const u8[:]) {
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

fn read_exact(fd: silly_transport::Descriptor, dst: u8[:], timeout_ms: i32 = 5000) -> bool {
    var offset: i64 = 0;
    while offset < dst.len {
        let res = silly_transport::read(fd, dst[offset..]);
        if res.status == silly_transport::IoStatus.Ready {
            offset += res.count;
            continue;
        }
        if res.status == silly_transport::IoStatus.Closed {
            return false;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let polled = silly_transport::poll(fds, interests, events, timeout_ms);
        if polled.status != silly_transport::IoStatus.Ready || events[0] == 0 {
            return false;
        }
    }
    return true;
}

fn read_frame(fd: silly_transport::Descriptor, timeout_ms: i32 = 5000) -> H2TestFrame, bool {
    var hdr: u8[9] = [0; 9];
    if !read_exact(fd, hdr, timeout_ms) {
        return H2TestFrame {
        }, false;
    }
    let parsed = http2_wire::parse_frame_header(hdr, 65536);
    assert(parsed.error == http2_wire::FrameError.None);
    var out = H2TestFrame {
        kind: parsed.header.kind,
        flags: parsed.header.flags,
        stream_id: parsed.header.stream_id,
        ..
    };
    if parsed.header.payload_bytes > 0 {
        out.payload.resize(parsed.header.payload_bytes, 0);
        if !read_exact(fd, out.payload, timeout_ms) {
            return H2TestFrame {
            }, false;
        }
    }
    return out, true;
}

fn send_frame(fd: silly_transport::Descriptor, kind: u8, flags: u8, stream_id: i64, payload: const u8[:]) {
    var hdr: u8[9] = [0; 9];
    let err = http2_wire::encode_frame_header_bytes(hdr, http2_wire::FrameHeader {
        payload_bytes: payload.len,
        kind: kind,
        flags: flags,
        stream_id: stream_id,
    });
    assert(err == http2_wire::FrameError.None);
    write_all(fd, hdr);
    if payload.len > 0 {
        write_all(fd, payload);
    }
}

fn add_hpack_field(fields: hpack::HpackFields&, name: u8[:], value: u8[:]) {
    fields.fields.push(hpack::HpackField {
        name_offset: fields.bytes.len,
        name_length: name.len,
        value_offset: fields.bytes.len + name.len,
        value_length: value.len,
    });
    fields.bytes.append(name);
    fields.bytes.append(value);
}

fn encode_connect_headers(path: u8[:]) -> u8[>..] {
    var fields = hpack::HpackFields {
    };
    add_hpack_field(fields, ":method", "CONNECT");
    add_hpack_field(fields, ":protocol", "websocket");
    add_hpack_field(fields, ":scheme", "http");
    add_hpack_field(fields, ":authority", "localhost");
    add_hpack_field(fields, ":path", path);
    var encoded: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    assert(hpack::encode(fields, encoded, -1) == hpack::HpackResult.Ok);
    var out: u8[>..] = [];
    out.append(encoded);
    return out;
}

fn encode_get_headers(path: u8[:]) -> u8[>..] {
    var fields = hpack::HpackFields {
    };
    add_hpack_field(fields, ":method", "GET");
    add_hpack_field(fields, ":scheme", "http");
    add_hpack_field(fields, ":authority", "localhost");
    add_hpack_field(fields, ":path", path);
    var encoded: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    assert(hpack::encode(fields, encoded, -1) == hpack::HpackResult.Ok);
    var out: u8[>..] = [];
    out.append(encoded);
    return out;
}

fn h2_client_handshake(fd: silly_transport::Descriptor, initial_window: i64 = 65535) {
    write_all(fd, http2_wire::HTTP2_PREFACE);
    let w = silly::h2_u32(initial_window);
    let settings: u8[6] = [0, 4, w[0], w[1], w[2], w[3]];
    send_frame(fd, 4, 0, 0, settings);
    var got_server_settings = false;
    var got_ack = false;
    while !got_server_settings || !got_ack {
        let frame, ok = read_frame(fd);
        assert(ok);
        if frame.kind == 4 {
            if (frame.flags & 1) != 0 {
                got_ack = true;
            } else {
                send_frame(fd, 4, 1, 0, "");
                got_server_settings = true;
            }
        }
    }
}

fn decode_status(decoder: hpack::HpackDecoder&, payload: const u8[:]) -> u8[>..] {
    var fields = hpack::HpackFields {
    };
    assert(hpack::decode(decoder, payload, fields) == hpack::HpackResult.Ok);
    for &f in fields.fields {
        let name = fields.bytes[f.name_offset..f.name_offset + f.name_length];
        if name == ":status" {
            var out: u8[>..] = [];
            out.append(fields.bytes[f.value_offset..f.value_offset + f.value_length]);
            return out;
        }
    }
    return [];
}

fn test_handler(ctx: Context&, route: i64) {
    if ctx.request.method == "CONNECT" {
        let port_msg, present = qpoll<UpstreamListenPort>();
        assert(present);
        assert(qput(port_msg));
        let upstream = connect_ready(port_msg.port);
        assert(silly::accept_tunnel(ctx, upstream, 200) == silly::ResponseError.None);
        return;
    }
    assert(silly::respond_text(ctx, 200, "hello-h2") == silly::ResponseError.None);
}

thread_fn run_h2_server(listener_fd: i32, wake_fd: i32, max_streams: i64, input_window: i64) {
    let options = silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "h2-tunnel-test",
            ..
        },
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
            limits: silly::Http2Limits {
                max_streams: max_streams,
                max_running_requests: 2,
                max_streaming_requests: 1,
                input_window_bytes: input_window,
                enable_connect_protocol: true,
                ..
            },
            ..
        },
        port: 0,
        limits: silly::Limits {
            body_bytes_max: 64 * 1024,
            output_bytes_max: 64 * 1024,
            ..
        },
        connections_max: 4,
        buffer_bytes_max: 16 * 1024 * 1024,
        work_bytes_per_turn: 4096,
        accepts_per_turn: 4,
        poll_timeout_ms: 10,
        tunnel: silly::TunnelOptions {
            enabled: true,
            max_tunnels: 8,
            io_timeout_ms: 5000,
        },
        ..
    };
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        limits: options.route_limits,
        ..
    };
    silly::connect(router, "/ws", 1);
    silly::connect(router, "/ws-bp", 2);
    silly::connect(router, "/hc", 3);
    silly::connect(router, "/closed-check", 4);
    silly::connect(router, "/t1", 5);
    silly::connect(router, "/t2", 6);
    silly::get(router, "/hello", 7);
    silly::get(router, "/over-cap", 8);
    silly::get(router, "/after-rst", 9);
    var plan = silly::prepare(router);
    plan.status_modules |= silly::ROUTE_ALLOW_CONNECT_BIT;
    let result = silly::run_prepared_server(options, silly_transport::Descriptor {
        fd: listener_fd,
    }, silly_transport::Descriptor {
        fd: wake_fd,
    }, plan, test_handler);
    assert(qput(ServerStop {
        ok: result.ok,
    }));
}

fn accept_upstream(listener_fd: i32) -> silly_transport::Descriptor {
    var listener = silly_transport::Descriptor {
        fd: listener_fd,
    };
    var fds: i32[1] = [listener.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    let acc = silly_transport::accept(listener);
    assert(acc.status == silly_transport::IoStatus.Ready);
    return acc.descriptor;
}

fn start_h2_harness(max_streams: i64, initial_window: i64 = 65535) -> TestHarness {
    let us_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(us_listener.status == silly_transport::IoStatus.Ready);
    let us_port = silly_transport::local_port(us_listener.descriptor).count as i32;
    assert(qput(UpstreamListenPort {
        port: us_port,
    }));

    let srv_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(srv_listener.status == silly_transport::IoStatus.Ready);
    let srv_port = silly_transport::local_port(srv_listener.descriptor).count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let srv_thread = thread_spawn(run_h2_server, srv_listener.descriptor.fd, wake.reader.fd, max_streams, 16384);
    let client = connect_ready(srv_port);
    h2_client_handshake(client, initial_window);
    return TestHarness {
        us_listener: us_listener.descriptor,
        wake_writer: wake.writer,
        srv_thread: srv_thread,
        client: client,
    };
}

fn stop_h2_harness(h: TestHarness, assert_stop_ok: bool) {
    let _ = silly_transport::close(h.client);
    let _ = silly_transport::close(h.us_listener);
    const wake_byte: u8[1] = [1];
    write_all(h.wake_writer, wake_byte);
    let _ = silly_transport::close(h.wake_writer);
    assert(thread_wait(h.srv_thread));
    let stop, has_stop = qpoll<ServerStop>();
    if assert_stop_ok {
        assert(has_stop);
        assert(stop.ok);
    }
    let _, _ = qpoll<UpstreamListenPort>();
}

fn open_h2_tunnel(client: silly_transport::Descriptor, decoder: hpack::HpackDecoder&,
    us_listener: silly_transport::Descriptor, stream_id: i64, path: u8[:]) -> silly_transport::Descriptor {
        send_frame(client, 1, 4, stream_id, encode_connect_headers(path));
        let f, ok = read_frame(client);
        assert(ok);
        assert(f.kind == 1);
        assert(f.stream_id == stream_id);
        assert((f.flags & 1) == 0);
        assert(decode_status(decoder, f.payload) == "200");
        return accept_upstream(us_listener.fd);
    }

fn wait_fd_eof(fd: silly_transport::Descriptor) {
    var eof_buf: u8[16] = [0; 16];
    while true {
        let res = silly_transport::read(fd, eof_buf);
        if res.status == silly_transport::IoStatus.Closed {
            break;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
}
