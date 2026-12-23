import silly from "../../..";
import test_helpers from "../../support/shared";

import .compression_socket_support;
import test_helpers.web.body_socket_fixture;

fn h2_push_u24(out: u8[>..]&, value: i64) {
    out.push(((value >> 16) & 255) as u8);
    out.push(((value >> 8) & 255) as u8);
    out.push((value & 255) as u8);
}

fn h2_push_u32(out: u8[>..]&, value: i64) {
    out.push(((value >> 24) & 255) as u8);
    out.push(((value >> 16) & 255) as u8);
    out.push(((value >> 8) & 255) as u8);
    out.push((value & 255) as u8);
}

fn h2_push_frame(out: u8[>..]&, frame_type: u8, flags: u8, stream_id: i64, payload: const u8[:]) {
    h2_push_u24(out, payload.len);
    out.push(frame_type);
    out.push(flags);
    h2_push_u32(out, stream_id);
    for b in payload {
        out.push(b);
    }
}

fn h2_push_hpack_literal(out: u8[>..]&, name: const u8[:], value: const u8[:]) {
    out.push(0x00);
    out.push(name.len as u8);
    for b in name {
        out.push(b);
    }
    out.push(value.len as u8);
    for b in value {
        out.push(b);
    }
}

fn h2_read_exact(socket: silly_transport::Descriptor, n: i64) -> u8[>..] {
    var out: u8[>..] = [];
    var buf: u8[2048];
    while out.len < n {
        let want = if n - out.len < 2048 {
            n - out.len
        } else {
            2048
        };
        let res = silly_transport::read(socket, buf[..want]);
        if res.status == silly_transport::IoStatus.Ready && res.count > 0 {
            for i in 0..res.count {
                out.push(buf[i]);
            }
        } else if res.status == silly_transport::IoStatus.WouldBlock {
            sleep_ms(1);
        } else {
            break;
        }
    }
    return out;
}

struct H2Frame {
    ok: bool,
    ftype: u8,
    flags: u8,
    sid: i64,
    payload: u8[>..],
}

fn h2_read_frame(socket: silly_transport::Descriptor) -> H2Frame {
    let hdr = h2_read_exact(socket, 9);
    if hdr.len < 9 {
        var empty: u8[>..] = [];
        return H2Frame {
            ok: false,
            ftype: 0,
            flags: 0,
            sid: 0,
            payload: empty,
        };
    }
    let length = ((hdr[0] as i64) << 16) | ((hdr[1] as i64) << 8) | hdr[2];
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = (((hdr[5] as i64) & 0x7f) << 24)
        | ((hdr[6] as i64) << 16)
        | ((hdr[7] as i64) << 8)
        | hdr[8];
    let payload = h2_read_exact(socket, length);
    return H2Frame {
        ok: payload.len >= length,
        ftype: frame_type,
        flags: flags,
        sid: stream_id,
        payload: payload,
    };
}

fn h2_send_window_update(socket: silly_transport::Descriptor, stream_id: i64, inc: i64) {
    var frame: u8[>..] = [];
    var payload: u8[>..] = [];
    h2_push_u32(payload, inc);
    h2_push_frame(frame, 8, 0, stream_id, payload);
    body_socket::send_bytes(socket, frame);
}

fn h2_send_request(
    socket: silly_transport::Descriptor,
    path: const u8[:],
    accept_encoding: const u8[:],
    initial_window: i64,
) {
    var preface: u8[>..] = [];
    for b in "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        preface.push(b);
    }
    var settings: u8[>..] = [];
    if initial_window > 0 {
        settings.push(0);
        settings.push(4);
        h2_push_u32(settings, initial_window);
    }
    h2_push_frame(preface, 4, 0, 0, settings);
    var hdr: u8[>..] = [];
    h2_push_hpack_literal(hdr, ":method", "GET");
    h2_push_hpack_literal(hdr, ":path", path);
    h2_push_hpack_literal(hdr, ":scheme", "http");
    h2_push_hpack_literal(hdr, ":authority", "localhost");
    h2_push_hpack_literal(hdr, "accept-encoding", accept_encoding);
    h2_push_frame(preface, 1, 0x05, 1, hdr);
    body_socket::send_bytes(socket, preface);
}

fn test_h2_stream_gzip(port: i32) {
    var s1 = body_socket::connect(port);
    h2_send_request(s1, "/stream", "gzip", 0);
    var empty_payload: u8[>..] = [];
    var saw_headers1 = false;
    var saw_end1 = false;
    var data1: u8[>..] = [];
    while !saw_end1 {
        let f = h2_read_frame(s1);
        assert(f.ok);
        if f.ftype == 4 && (f.flags & 0x01) == 0 {
            var ack: u8[>..] = [];
            h2_push_frame(ack, 4, 0x01, 0, empty_payload);
            body_socket::send_bytes(s1, ack);
        } else if f.ftype == 1 && f.sid == 1 {
            saw_headers1 = true;
            assert(find_bytes(f.payload, "content-length") < 0);
        } else if f.ftype == 0 && f.sid == 1 {
            for b in f.payload {
                data1.push(b);
            }
            if (f.flags & 0x01) != 0 {
                saw_end1 = true;
            }
        }
    }
    assert(saw_headers1);
    assert(saw_end1);
    assert(data1.len >= 2);
    assert(data1[0] == 0x1f);
    assert(data1[1] == 0x8b);
    let _ = silly_transport::close(s1);
    sleep_ms(20);
    assert(silly::compress_active_slots() == 0);
}

fn test_h2_stream_zstd_backpressure(port: i32) {
    var s2 = body_socket::connect(port);
    h2_send_request(s2, "/slow", "zstd", 128);
    var empty_payload: u8[>..] = [];
    var saw_end2 = false;
    var data2: u8[>..] = [];
    while !saw_end2 {
        let f = h2_read_frame(s2);
        assert(f.ok);
        if f.ftype == 4 && (f.flags & 0x01) == 0 {
            var ack: u8[>..] = [];
            h2_push_frame(ack, 4, 0x01, 0, empty_payload);
            body_socket::send_bytes(s2, ack);
        } else if f.ftype == 0 && f.sid == 1 {
            for b in f.payload {
                data2.push(b);
            }
            if f.payload.len > 0 {
                h2_send_window_update(s2, 0, f.payload.len);
                h2_send_window_update(s2, 1, f.payload.len);
            }
            if (f.flags & 0x01) != 0 {
                saw_end2 = true;
            }
        }
    }
    assert(saw_end2);
    assert(data2.len >= 4);
    assert(data2[0] == 0x28);
    assert(data2[1] == 0xb5);
    assert(data2[2] == 0x2f);
    assert(data2[3] == 0xfd);
    let _ = silly_transport::close(s2);
    sleep_ms(20);
    assert(silly::compress_active_slots() == 0);
}

fn test_h2_stream_br_rst(port: i32) {
    var s3 = body_socket::connect(port);
    h2_send_request(s3, "/slow", "br", 0);
    var empty_payload: u8[>..] = [];
    var sent_rst = false;
    while !sent_rst {
        let f = h2_read_frame(s3);
        assert(f.ok);
        if f.ftype == 4 && (f.flags & 0x01) == 0 {
            var ack: u8[>..] = [];
            h2_push_frame(ack, 4, 0x01, 0, empty_payload);
            body_socket::send_bytes(s3, ack);
        } else if f.ftype == 0 && f.sid == 1 {
            var rst: u8[>..] = [];
            var rst_payload: u8[>..] = [];
            h2_push_u32(rst_payload, 8);
            h2_push_frame(rst, 3, 0, 1, rst_payload);
            body_socket::send_bytes(s3, rst);
            sent_rst = true;
        }
    }
    sleep_ms(50);
    let _ = silly_transport::close(s3);
    assert(silly::compress_active_slots() == 0);
}

fn test_h2_streaming_compression() {
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port_res = silly_transport::local_port(listener.descriptor);
    assert(port_res.status == silly_transport::IoStatus.Ready);
    let port = port_res.count as i32;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let owner = thread_spawn(server_thread, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    test_h2_stream_gzip(port);
    test_h2_stream_zstd_backpressure(port);
    test_h2_stream_br_rst(port);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
}

fn deferred_handle(ctx: silly::Context<App, silly::StaticTransfer> & , route: Route) {
    let dir = str("/Users/bob/repos/silly-on-the-fly-response-compression/",
        "tests/policy/compression");
    let root_res = silly::open_file_root(dir);
    assert(root_res.ok);
    var pool = silly::start_file_executor();
    let mount = silly::file_mount_with_default_index(silly::FileMount {
        executor: pool.executor,
        root: root_res.root,
        pending_bytes_max: 4096,
        ..
    });
    assert(silly::static_mount_response(ctx, mount, "/compression_socket_test.goose") == silly::ResponseError.None);
}

fn deferred_step(
    state: silly::StaticTransfer&,
    event: silly::StreamEvent,
    out: silly::ChunkWriter&,
) -> silly::StreamStep {
    return silly::static_file_step(state, event, out);
}

thread_fn deferred_server_thread(listener_fd: i32, wake_fd: i32) {
    var options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
            ..
        },
        ..
    };
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    var comp = silly::compression_on();
    comp.min_size = 64;
    router.compress(comp);
    router.get("/deferred", Route {
        kind: 0,
    });
    var plan = silly::prepare(router);
    var app = App {
        ..
    };
    var listener = silly_transport::Descriptor {
        fd: listener_fd,
    };
    var wake = silly_transport::Descriptor {
        fd: wake_fd,
    };
    let _ = silly::run_prepared_stream_server<Route, App, silly::StaticTransfer>(
        options, listener, wake, plan, app, deferred_handle, deferred_step, lifecycle);
}

fn test_h2_deferred_compression() {
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port_res = silly_transport::local_port(listener.descriptor);
    assert(port_res.status == silly_transport::IoStatus.Ready);
    let port = port_res.count as i32;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let owner = thread_spawn(deferred_server_thread, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    var s4 = body_socket::connect(port);
    h2_send_request(s4, "/deferred", "gzip", 0);
    var empty_payload: u8[>..] = [];
    var saw_headers4 = false;
    var saw_end4 = false;
    var data4: u8[>..] = [];
    while !saw_end4 {
        let f = h2_read_frame(s4);
        assert(f.ok);
        if f.ftype == 4 && (f.flags & 0x01) == 0 {
            var ack: u8[>..] = [];
            h2_push_frame(ack, 4, 0x01, 0, empty_payload);
            body_socket::send_bytes(s4, ack);
        } else if f.ftype == 1 && f.sid == 1 {
            saw_headers4 = true;
            assert(find_bytes(f.payload, "content-length") < 0);
        } else if f.ftype == 0 && f.sid == 1 {
            for b in f.payload {
                data4.push(b);
            }
            if (f.flags & 0x01) != 0 {
                saw_end4 = true;
            }
        }
    }
    assert(saw_headers4);
    assert(saw_end4);
    assert(data4.len > 0);
    let _ = silly_transport::close(s4);
    sleep_ms(20);
    assert(silly::compress_active_slots() == 0);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
}
