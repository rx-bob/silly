namespace h2_tunnel_flow_control_test;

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

struct H2TestFrame {
    kind: u8 = 0,
    flags: u8 = 0,
    stream_id: i64 = 0,
    payload: u8[>..] = [],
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
    // Read server SETTINGS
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
    plan.allow_connect = true;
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

fn test_concurrent_tunnel_and_get() {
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

    let srv_thread = thread_spawn(run_h2_server, srv_listener.descriptor.fd, wake.reader.fd, 4, 16384);

    let client = connect_ready(srv_port);
    h2_client_handshake(client);
    var decoder = hpack::HpackDecoder {
    };

    // Stream 1: Extended CONNECT WebSocket tunnel
    let connect_hdrs = encode_connect_headers("/ws");
    send_frame(client, 1, 4, 1, connect_hdrs);
    let f1, ok1 = read_frame(client);
    if !ok1 || f1.kind != 1 || f1.stream_id != 1 || (f1.flags & 1) != 0 {
        print("UNEXPECTED f1: ok=", ok1, " kind=", f1.kind, " flags=", f1.flags, " sid=", f1.stream_id, " len=", f1.payload.len);
        if f1.kind == 1 {
            print("  status=", decode_status(decoder, f1.payload));
        }
        if f1.kind == 3 && f1.payload.len == 4 {
            print("  RST code=", http2_wire::settings_u32(f1.payload));
        }
    }
    assert(ok1 && f1.kind == 1 && f1.stream_id == 1 && (f1.flags & 1) == 0);
    assert(decode_status(decoder, f1.payload) == "200");

    let upstream = accept_upstream(us_listener.descriptor.fd);

    // Stream 3: Concurrent normal GET on same H2 session
    let get_hdrs = encode_get_headers("/hello");
    send_frame(client, 1, 5, 3, get_hdrs);
    var get_body: u8[>..] = [];
    var get_done = false;
    var get_status_ok = false;
    while !get_done {
        let f, ok = read_frame(client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        assert(f.stream_id == 3);
        if f.kind == 1 {
            assert(decode_status(decoder, f.payload) == "200");
            get_status_ok = true;
        } else if f.kind == 0 {
            get_body.append(f.payload);
        }
        if (f.flags & 1) != 0 {
            get_done = true;
        }
    }
    assert(get_status_ok && get_body == "hello-h2");

    // Exchange data on Stream 1 tunnel
    send_frame(client, 0, 0, 1, "ping-ws");
    var us_buf: u8[64] = [0; 64];
    assert(read_exact(upstream, us_buf[..7]));
    assert(us_buf[..7] == "ping-ws");
    write_all(upstream, "pong-ws");

    var ws_reply: u8[>..] = [];
    while ws_reply.len < 7 {
        let f, ok = read_frame(client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        assert(f.kind == 0 && f.stream_id == 1);
        ws_reply.append(f.payload);
    }
    assert(ws_reply == "pong-ws");

    // Close both sides cleanly
    send_frame(client, 0, 1, 1, "");
    var eof_buf: u8[16] = [0; 16];
    while true {
        let res = silly_transport::read(upstream, eof_buf);
        if res.status == silly_transport::IoStatus.Closed {
            break;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [upstream.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    let _ = silly_transport::close(upstream);

    while true {
        let f, ok = read_frame(client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        if f.kind == 0 && f.stream_id == 1 && (f.flags & 1) != 0 {
            break;
        }
    }

    let _ = silly_transport::close(client);
    let _ = silly_transport::close(us_listener.descriptor);
    const wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv_thread));
    let stop, has_stop = qpoll<ServerStop>();
    assert(has_stop && stop.ok);
    let _, _ = qpoll<UpstreamListenPort>();
}

fn test_window_starvation_backpressure() {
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

    let srv_thread = thread_spawn(run_h2_server, srv_listener.descriptor.fd, wake.reader.fd, 4, 16384);

    let client = connect_ready(srv_port);
    // Small peer INITIAL_WINDOW_SIZE = 4096 B, and send NO WINDOW_UPDATE yet.
    h2_client_handshake(client, 4096);
    var decoder = hpack::HpackDecoder {
    };

    let connect_hdrs = encode_connect_headers("/ws-bp");
    send_frame(client, 1, 4, 1, connect_hdrs);
    let f1, ok1 = read_frame(client);
    assert(ok1 && f1.kind == 1 && f1.stream_id == 1);
    assert(decode_status(decoder, f1.payload) == "200");

    let upstream = accept_upstream(us_listener.descriptor.fd);

    // Upstream writes in 16 KiB chunks up to 2 MiB until backpressure stalls it with WouldBlock
    var chunk: u8[16384] = [0; 16384];
    for i in chunk.len {
        chunk[i] = ((i * 13 + 5) % 251) as u8;
    }
    let max_push: i64 = 2 * 1024 * 1024;
    var us_sent: i64 = 0;
    var saw_would_block = false;
    while us_sent < max_push {
        let off = us_sent % chunk.len;
        let res = silly_transport::write_parts(upstream, chunk[off..], silly::EMPTY_TUNNEL_RING);
        if res.status == silly_transport::IoStatus.Ready && res.count > 0 {
            us_sent += res.count;
            continue;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        saw_would_block = true;
        break;
    }
    // Client reads the initial 4096 B allowed by INITIAL_WINDOW_SIZE
    var ds_received: i64 = 0;
    while ds_received < 4096 {
        let f, ok = read_frame(client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        assert(f.kind == 0 && f.stream_id == 1);
        for i in f.payload.len {
            assert(f.payload[i] == chunk[(ds_received + i) % chunk.len]);
        }
        ds_received += f.payload.len;
    }
    assert(ds_received == 4096);

    // Verify no further DATA arrives while window is starved (0)
    let _, extra = read_frame(client, 60);
    assert(!extra);

    // Keep pushing from upstream if not yet WouldBlock (until kernel socket + us_to_ds fill)
    while us_sent < max_push {
        let off = us_sent % chunk.len;
        let res = silly_transport::write_parts(upstream, chunk[off..], silly::EMPTY_TUNNEL_RING);
        if res.status == silly_transport::IoStatus.Ready && res.count > 0 {
            us_sent += res.count;
            continue;
        }
        if res.status == silly_transport::IoStatus.WouldBlock {
            saw_would_block = true;
            break;
        }
    }
    assert(saw_would_block);

    // Now replenish stream + connection windows
    send_frame(client, 8, 0, 0, silly::h2_u32(us_sent + 65536));
    send_frame(client, 8, 0, 1, silly::h2_u32(us_sent + 65536));

    // Drain all us_sent bytes and verify data integrity
    while ds_received < us_sent {
        var fds: i32[1] = [client.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let polled = silly_transport::poll(fds, interests, events, 5000);
        assert(polled.status == silly_transport::IoStatus.Ready && (events[0] & silly_transport::READ) != 0);
        let f, ok = read_frame(client, 5000);
        assert(ok);
        if f.kind == 0 && f.stream_id == 1 {
            for i in f.payload.len {
                assert(f.payload[i] == chunk[(ds_received + i) % chunk.len]);
            }
            ds_received += f.payload.len;
        }
    }
    assert(ds_received == us_sent);

    let _ = silly_transport::close(upstream);
    let _ = silly_transport::close(client);
    let _ = silly_transport::close(us_listener.descriptor);
    const wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv_thread));
    let _, _ = qpoll<ServerStop>();
    let _, _ = qpoll<UpstreamListenPort>();
}

fn test_half_close_end_stream_and_data_after_eof() {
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

    let srv_thread = thread_spawn(run_h2_server, srv_listener.descriptor.fd, wake.reader.fd, 4, 16384);

    let client = connect_ready(srv_port);
    h2_client_handshake(client);
    var decoder = hpack::HpackDecoder {
    };

    // Stream 1: half-close END_STREAM symmetry
    send_frame(client, 1, 4, 1, encode_connect_headers("/hc"));
    let f1, ok1 = read_frame(client);
    assert(ok1 && f1.kind == 1 && f1.stream_id == 1);
    assert(decode_status(decoder, f1.payload) == "200");
    let upstream1 = accept_upstream(us_listener.descriptor.fd);

    var send_buf: u8[8192] = [0; 8192];
    for i in send_buf.len {
        send_buf[i] = (i % 199) as u8;
    }
    send_frame(client, 0, 0, 1, send_buf[..4096]);
    send_frame(client, 0, 1, 1, send_buf[4096..]);

    // Upstream reads 8192 bytes then sees EOF (SHUT_WR)
    var recv_buf: u8[2048] = [0; 2048];
    var us_total: i64 = 0;
    while true {
        let res = silly_transport::read(upstream1, recv_buf);
        if res.status == silly_transport::IoStatus.Ready {
            for i in res.count {
                assert(recv_buf[i] == send_buf[us_total + i]);
            }
            us_total += res.count;
            continue;
        }
        if res.status == silly_transport::IoStatus.Closed {
            break;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [upstream1.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    assert(us_total == 8192);

    // Upstream sends 16384 B tail data after SHUT_WR, then closes
    var tail: u8[16384] = [0; 16384];
    for i in tail.len {
        tail[i] = ((i * 7 + 3) % 251) as u8;
    }
    write_all(upstream1, tail);
    let _ = silly_transport::close(upstream1);

    var ds_total: i64 = 0;
    var got_end_stream = false;
    while !got_end_stream {
        let f, ok = read_frame(client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        assert(f.kind == 0 && f.stream_id == 1);
        for i in f.payload.len {
            assert(f.payload[i] == tail[ds_total + i]);
        }
        ds_total += f.payload.len;
        if (f.flags & 1) != 0 {
            got_end_stream = true;
        }
    }
    assert(ds_total == 16384);

    // Stream 3: DATA after END_STREAM must be rejected with RST_STREAM(STREAM_CLOSED = 5)
    send_frame(client, 1, 4, 3, encode_connect_headers("/closed-check"));
    let f3, ok3 = read_frame(client);
    assert(ok3 && f3.kind == 1 && f3.stream_id == 3);
    assert(decode_status(decoder, f3.payload) == "200");
    let upstream3 = accept_upstream(us_listener.descriptor.fd);
    send_frame(client, 0, 1, 3, "last");
    send_frame(client, 0, 0, 3, "after-eof");
    var got_rst = false;
    while !got_rst {
        let f, ok = read_frame(client);
        assert(ok);
        if f.kind == 3 && f.stream_id == 3 {
            let code = http2_wire::settings_u32(f.payload);
            assert(code == 5);
            got_rst = true;
        }
    }
    let _ = silly_transport::close(upstream3);
    let _ = silly_transport::close(client);
    let _ = silly_transport::close(us_listener.descriptor);
    const wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv_thread));
    let _, _ = qpoll<ServerStop>();
    let _, _ = qpoll<UpstreamListenPort>();
}

fn test_max_streams_cap_and_rst_stream() {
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

    // max_streams = 2
    let srv_thread = thread_spawn(run_h2_server, srv_listener.descriptor.fd, wake.reader.fd, 2, 16384);

    let client = connect_ready(srv_port);
    h2_client_handshake(client);
    var decoder = hpack::HpackDecoder {
    };

    // Stream 1: Tunnel 1
    send_frame(client, 1, 4, 1, encode_connect_headers("/t1"));
    let f1, ok1 = read_frame(client);
    assert(ok1 && f1.kind == 1 && f1.stream_id == 1);
    assert(decode_status(decoder, f1.payload) == "200");
    let us1 = accept_upstream(us_listener.descriptor.fd);

    // Stream 3: Tunnel 2
    send_frame(client, 1, 4, 3, encode_connect_headers("/t2"));
    let f3, ok3 = read_frame(client);
    assert(ok3 && f3.kind == 1 && f3.stream_id == 3);
    assert(decode_status(decoder, f3.payload) == "200");
    let us3 = accept_upstream(us_listener.descriptor.fd);

    // Stream 5: 3rd concurrent stream exceeds max_streams=2 -> RST_STREAM(REFUSED_STREAM = 7)
    send_frame(client, 1, 5, 5, encode_get_headers("/over-cap"));
    let f5, ok5 = read_frame(client);
    assert(ok5 && f5.kind == 3 && f5.stream_id == 5);
    assert(http2_wire::settings_u32(f5.payload) == 7);

    // Send RST_STREAM(CANCEL = 8) on Stream 1 -> immediately tears down us1 and frees capacity
    send_frame(client, 3, 0, 1, silly::h2_u32(8));
    var eof_buf: u8[16] = [0; 16];
    while true {
        let res = silly_transport::read(us1, eof_buf);
        if res.status == silly_transport::IoStatus.Closed {
            break;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [us1.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    let _ = silly_transport::close(us1);

    // Stream 7: now succeeds because Stream 1 freed a slot!
    send_frame(client, 1, 5, 7, encode_get_headers("/after-rst"));
    var got_7 = false;
    while !got_7 {
        let f, ok = read_frame(client);
        assert(ok);
        if f.stream_id == 7 && f.kind == 1 {
            assert(decode_status(decoder, f.payload) == "200");
        }
        if f.stream_id == 7 && (f.flags & 1) != 0 {
            got_7 = true;
        }
    }

    let _ = silly_transport::close(us3);
    let _ = silly_transport::close(client);
    let _ = silly_transport::close(us_listener.descriptor);
    const wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv_thread));
    let _, _ = qpoll<ServerStop>();
    let _, _ = qpoll<UpstreamListenPort>();
}

fn run() {
    qlimit<UpstreamListenPort>(1);
    qlimit<ServerStop>(1);
    test_concurrent_tunnel_and_get();
    test_window_starvation_backpressure();
    test_half_close_end_stream_and_data_after_eof();
    test_max_streams_cap_and_rst_stream();
    print("h2 tunnel flow control tests passed");
}

fn::main() {
    h2_tunnel_flow_control_test::run();
}
