import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";
import std;

import test_helpers.web.body_socket_fixture;

struct Route {
    kind: i32 = 0,
}

struct App {
    chunk_size: i64 = 1024,
    total_chunks: i64 = 8,
}

struct StreamState {
    sent_chunks: i64 = 0,
    total_chunks: i64 = 8,
    chunk_size: i64 = 1024,
    bypass: bool = false,
}

fn lifecycle(app: App&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn handle(ctx: silly::Context<App, StreamState>&, route: Route) {
    let bypass = ctx.request.target == "/bypass";
    let state = StreamState {
        sent_chunks: 0,
        total_chunks: if ctx.request.target == "/slow" { 64 } else { 8 },
        chunk_size: 1024,
        bypass: bypass,
    };
    assert(ctx.stream(200, state, silly::StreamOptions {
        content_type: "text/plain",
        pending_bytes_max: 4096,
    }) == silly::ResponseError.None);
    let _ = silly::add_header(ctx.response, "ETag", "\"abc\"");
    if bypass {
        let _ = silly::add_header(ctx.response, "Content-Encoding", "gzip");
    }
}

fn step(state: StreamState&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    if event == silly::StreamEvent.Cancelled {
        return silly::StreamStep.Done;
    }
    if state.sent_chunks >= state.total_chunks {
        return silly::StreamStep.Done;
    }
    var buf: u8[>..] = [];
    for i in state.chunk_size {
        buf.push(('A' + ((state.sent_chunks + i) % 26)) as u8);
    }
    assert(silly::append(out, buf));
    state.sent_chunks += 1;
    return silly::StreamStep.Chunk {
        flush: true,
        next: silly::Wake.Ready,
    };
}

thread_fn server_thread(listener_fd: i32, wake_fd: i32) {
    var options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 { .. },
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
    router.get("/stream", Route { kind: 0 });
    router.get("/slow", Route { kind: 1 });
    router.get("/bypass", Route { kind: 2 });
    var plan = silly::prepare(router);
    var app = App {};
    let _ = silly::run_prepared_stream_server<Route, App, StreamState>(
        options,
        silly_transport::Descriptor { fd: listener_fd },
        silly_transport::Descriptor { fd: wake_fd },
        plan,
        app,
        handle,
        step,
        lifecycle);
}

fn find_bytes(haystack: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || haystack.len < needle.len {
        return -1;
    }
    for i in haystack.len - needle.len + 1 {
        var matched = true;
        for j in needle.len {
            if haystack[i + j] != needle[j] {
                matched = false;
                break;
            }
        }
        if matched {
            return i;
        }
    }
    return -1;
}

fn read_until_closed(socket: silly_transport::Descriptor, max_chunk: i64) -> u8[>..] {
    var output: u8[>..] = [];
    var bytes: u8[1024] = [0; 1024];
    let cap = if max_chunk > 0 && max_chunk < 1024 { max_chunk } else { 1024 };
    let deadline = body_socket::now() + 10000;
    while body_socket::now() < deadline {
        let result = silly_transport::read(socket, bytes[..cap]);
        match result.status {
            Ready => {
                output.append(bytes[..result.count]);
            },
            Closed => {
                return output;
            },
            WouldBlock => {
                body_socket::ready(socket, silly_transport::READ, deadline);
            },
            Interrupted => {
            },
            _ => {
                assert(false);
            },
        }
    }
    assert(false);
    return output;
}

fn read_prefix_then_close(socket: silly_transport::Descriptor, min_bytes: i64) {
    var total: i64 = 0;
    var bytes: u8[256] = [0; 256];
    let deadline = body_socket::now() + 10000;
    while total < min_bytes && body_socket::now() < deadline {
        let result = silly_transport::read(socket, bytes);
        match result.status {
            Ready => {
                total += result.count;
            },
            Closed => {
                break;
            },
            WouldBlock => {
                body_socket::ready(socket, silly_transport::READ, deadline);
            },
            Interrupted => {
            },
            _ => {
                assert(false);
            },
        }
    }
    let _ = silly_transport::close(socket);
}

fn test_h1_streaming_compression() {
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

    // 1. Normal streaming compression (gzip)
    var s1 = body_socket::connect(port);
    body_socket::send_bytes(s1, "GET /stream HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n");
    let resp1 = read_until_closed(s1, 1024);
    let _ = silly_transport::close(s1);
    assert(find_bytes(resp1, "Content-Encoding: gzip\r\n") >= 0);
    assert(find_bytes(resp1, "Transfer-Encoding: chunked\r\n") >= 0);
    assert(find_bytes(resp1, "Vary: Accept-Encoding\r\n") >= 0);
    assert(silly::compress_active_slots() == 0);

    // 2. Slow-reader backpressure (zstd)
    var s2 = body_socket::connect(port);
    body_socket::send_bytes(s2, "GET /slow HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: zstd\r\nConnection: close\r\n\r\n");
    let resp2 = read_until_closed(s2, 64);
    let _ = silly_transport::close(s2);
    assert(find_bytes(resp2, "Content-Encoding: zstd\r\n") >= 0);
    assert(silly::compress_active_slots() == 0);

    // 3. Client abort mid-stream
    var s3 = body_socket::connect(port);
    body_socket::send_bytes(s3, "GET /slow HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n");
    read_prefix_then_close(s3, 128);
    sleep_ms(50);
    assert(silly::compress_active_slots() == 0);

    // 4. Bypass when Content-Encoding already set
    var s4 = body_socket::connect(port);
    body_socket::send_bytes(s4, "GET /bypass HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip\r\nConnection: close\r\n\r\n");
    let resp4 = read_until_closed(s4, 1024);
    let _ = silly_transport::close(s4);
    assert(find_bytes(resp4, "Content-Encoding: gzip\r\n") >= 0);
    assert(silly::compress_active_slots() == 0);

    // Shutdown server
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
}

fn h2_push_u24(out: u8[>..]& , value: i64) {
    out.push(((value >> 16) & 255) as u8);
    out.push(((value >> 8) & 255) as u8);
    out.push((value & 255) as u8);
}

fn h2_push_u32(out: u8[>..]& , value: i64) {
    out.push(((value >> 24) & 255) as u8);
    out.push(((value >> 16) & 255) as u8);
    out.push(((value >> 8) & 255) as u8);
    out.push((value & 255) as u8);
}

fn h2_push_frame(out: u8[>..]& , frame_type: u8, flags: u8, stream_id: i64, payload: const u8[:]) {
    h2_push_u24(out, payload.len);
    out.push(frame_type);
    out.push(flags);
    h2_push_u32(out, stream_id);
    for b in payload {
        out.push(b);
    }
}

fn h2_push_hpack_literal(out: u8[>..]& , name: const u8[:], value: const u8[:]) {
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
        return H2Frame { ok: false, ftype: 0, flags: 0, sid: 0, payload: empty };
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

    // 1. HTTP/2 streaming compression (gzip)
    var s1 = body_socket::connect(port);
    var preface1: u8[>..] = [];
    for b in "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        preface1.push(b);
    }
    var empty_payload: u8[>..] = [];
    h2_push_frame(preface1, 4, 0, 0, empty_payload);
    var hdr1: u8[>..] = [];
    h2_push_hpack_literal(hdr1, ":method", "GET");
    h2_push_hpack_literal(hdr1, ":path", "/stream");
    h2_push_hpack_literal(hdr1, ":scheme", "http");
    h2_push_hpack_literal(hdr1, ":authority", "localhost");
    h2_push_hpack_literal(hdr1, "accept-encoding", "gzip");
    h2_push_frame(preface1, 1, 0x05, 1, hdr1);
    body_socket::send_bytes(s1, preface1);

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
    assert(saw_headers1 && saw_end1 && data1.len >= 2);
    assert(data1[0] == 0x1f && data1[1] == 0x8b);
    let _ = silly_transport::close(s1);
    sleep_ms(20);
    assert(silly::compress_active_slots() == 0);

    // 2. HTTP/2 slow-window backpressure (zstd)
    var s2 = body_socket::connect(port);
    var preface2: u8[>..] = [];
    for b in "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        preface2.push(b);
    }
    var settings2: u8[>..] = [];
    // SETTINGS_INITIAL_WINDOW_SIZE (4) = 128
    settings2.push(0);
    settings2.push(4);
    h2_push_u32(settings2, 128);
    h2_push_frame(preface2, 4, 0, 0, settings2);
    var hdr2: u8[>..] = [];
    h2_push_hpack_literal(hdr2, ":method", "GET");
    h2_push_hpack_literal(hdr2, ":path", "/slow");
    h2_push_hpack_literal(hdr2, ":scheme", "http");
    h2_push_hpack_literal(hdr2, ":authority", "localhost");
    h2_push_hpack_literal(hdr2, "accept-encoding", "zstd");
    h2_push_frame(preface2, 1, 0x05, 1, hdr2);
    body_socket::send_bytes(s2, preface2);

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
    assert(saw_end2 && data2.len >= 4);
    assert(data2[0] == 0x28 && data2[1] == 0xb5 && data2[2] == 0x2f && data2[3] == 0xfd);
    let _ = silly_transport::close(s2);
    sleep_ms(20);
    assert(silly::compress_active_slots() == 0);

    // 3. HTTP/2 RST_STREAM cancellation mid-transfer (br)
    var s3 = body_socket::connect(port);
    var preface3: u8[>..] = [];
    for b in "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        preface3.push(b);
    }
    h2_push_frame(preface3, 4, 0, 0, empty_payload);
    var hdr3: u8[>..] = [];
    h2_push_hpack_literal(hdr3, ":method", "GET");
    h2_push_hpack_literal(hdr3, ":path", "/slow");
    h2_push_hpack_literal(hdr3, ":scheme", "http");
    h2_push_hpack_literal(hdr3, ":authority", "localhost");
    h2_push_hpack_literal(hdr3, "accept-encoding", "br");
    h2_push_frame(preface3, 1, 0x05, 1, hdr3);
    body_socket::send_bytes(s3, preface3);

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
            h2_push_u32(rst_payload, 8); // CANCEL
            h2_push_frame(rst, 3, 0, 1, rst_payload);
            body_socket::send_bytes(s3, rst);
            sent_rst = true;
        }
    }
    sleep_ms(50);
    let _ = silly_transport::close(s3);
    assert(silly::compress_active_slots() == 0);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
}

fn deferred_handle(ctx: silly::Context<App, silly::StaticTransfer>&, route: Route) {
    let root_res = silly::open_file_root("/Users/bob/repos/silly-on-the-fly-response-compression/tests/policy/compression");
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

fn deferred_step(state: silly::StaticTransfer&, event: silly::StreamEvent,
    out: silly::ChunkWriter&) -> silly::StreamStep {
    return silly::static_file_step(state, event, out);
}

thread_fn deferred_server_thread(listener_fd: i32, wake_fd: i32) {
    var options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 { .. },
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
    router.get("/deferred", Route { kind: 0 });
    var plan = silly::prepare(router);
    var app = App { .. };
    var listener = silly_transport::Descriptor { fd: listener_fd };
    var wake = silly_transport::Descriptor { fd: wake_fd };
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
    var preface4: u8[>..] = [];
    for b in "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        preface4.push(b);
    }
    var empty_payload: u8[>..] = [];
    h2_push_frame(preface4, 4, 0, 0, empty_payload);
    var hdr4: u8[>..] = [];
    h2_push_hpack_literal(hdr4, ":method", "GET");
    h2_push_hpack_literal(hdr4, ":path", "/deferred");
    h2_push_hpack_literal(hdr4, ":scheme", "http");
    h2_push_hpack_literal(hdr4, ":authority", "localhost");
    h2_push_hpack_literal(hdr4, "accept-encoding", "gzip");
    h2_push_frame(preface4, 1, 0x05, 1, hdr4);
    body_socket::send_bytes(s4, preface4);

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
    assert(saw_headers4 && saw_end4 && data4.len > 0);
    let _ = silly_transport::close(s4);
    sleep_ms(20);
    assert(silly::compress_active_slots() == 0);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
}

fn buffered_handle(ctx: silly::Context<App, silly::NoStream>&, route: Route) {
    if route.kind == 0 {
        var body: u8[>..] = [];
        for i in 256 {
            body.push(('a' + (i % 26)) as u8);
        }
        ctx.text(200, body);
        assert(silly::add_header(ctx.response, "ETag", "\"v1\"") == silly::ResponseError.None);
        assert(silly::add_header(ctx.response, "Vary", "Origin") == silly::ResponseError.None);
        return;
    }
    if route.kind == 1 {
        ctx.text(200, "too-short-body!!");
        return;
    }
    if route.kind == 2 {
        var body: u8[>..] = [];
        for i in 256 {
            body.push((i & 255) as u8);
        }
        assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
        assert(silly::add_header(ctx.response, "Content-Type", "image/png") == silly::ResponseError.None);
        assert(silly::append_body(ctx.response, body) == silly::ResponseError.None);
        assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
        return;
    }
    var body: u8[>..] = [];
    for i in 256 {
        body.push(('x' + (i % 3)) as u8);
    }
    ctx.text(200, body);
    assert(silly::add_header(ctx.response, "Cache-Control", "no-transform") == silly::ResponseError.None);
}

thread_fn buffered_server_thread(listener_fd: i32, wake_fd: i32) {
    var options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 { .. },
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
    router.get("/big", Route { kind: 0 });
    router.get("/small", Route { kind: 1 });
    router.get("/image", Route { kind: 2 });
    router.get("/no-transform", Route { kind: 3 });
    var plan = silly::prepare(router);
    var app = App {};
    let _ = silly::run_prepared_server<Route, App>(
        options,
        silly_transport::Descriptor { fd: listener_fd },
        silly_transport::Descriptor { fd: wake_fd },
        plan,
        app,
        buffered_handle);
}

fn test_h1_buffered_compression() {
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port_res = silly_transport::local_port(listener.descriptor);
    assert(port_res.status == silly_transport::IoStatus.Ready);
    let port = port_res.count as i32;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let owner = thread_spawn(buffered_server_thread, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    // 1. br preferred over zstd/gzip + ETag weakening + Vary merge
    var s1 = body_socket::connect(port);
    body_socket::send_bytes(s1, "GET /big HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, zstd, gzip\r\nConnection: close\r\n\r\n");
    let r1 = read_until_closed(s1, 1024);
    let _ = silly_transport::close(s1);
    assert(find_bytes(r1, "Content-Encoding: br\r\n") >= 0);
    assert(find_bytes(r1, "ETag: W/\"v1\"\r\n") >= 0);
    assert(find_bytes(r1, "Vary: Origin, Accept-Encoding\r\n") >= 0);

    // 2. zstd
    var s2 = body_socket::connect(port);
    body_socket::send_bytes(s2, "GET /big HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: zstd, gzip\r\nConnection: close\r\n\r\n");
    let r2 = read_until_closed(s2, 1024);
    let _ = silly_transport::close(s2);
    assert(find_bytes(r2, "Content-Encoding: zstd\r\n") >= 0);
    assert(find_bytes(r2, "ETag: W/\"v1\"\r\n") >= 0);
    assert(find_bytes(r2, "Vary: Origin, Accept-Encoding\r\n") >= 0);

    // 3. gzip
    var s3 = body_socket::connect(port);
    body_socket::send_bytes(s3, "GET /big HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n");
    let r3 = read_until_closed(s3, 1024);
    let _ = silly_transport::close(s3);
    assert(find_bytes(r3, "Content-Encoding: gzip\r\n") >= 0);
    assert(find_bytes(r3, "ETag: W/\"v1\"\r\n") >= 0);
    assert(find_bytes(r3, "Vary: Origin, Accept-Encoding\r\n") >= 0);

    // 4. No Accept-Encoding -> identity
    var s4 = body_socket::connect(port);
    body_socket::send_bytes(s4, "GET /big HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let r4 = read_until_closed(s4, 1024);
    let _ = silly_transport::close(s4);
    assert(find_bytes(r4, "Content-Encoding:") < 0);
    assert(find_bytes(r4, "ETag: \"v1\"\r\n") >= 0);
    assert(find_bytes(r4, "Vary: Origin\r\n") >= 0);

    // 5. < min_size skip
    var s5 = body_socket::connect(port);
    body_socket::send_bytes(s5, "GET /small HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip\r\nConnection: close\r\n\r\n");
    let r5 = read_until_closed(s5, 1024);
    let _ = silly_transport::close(s5);
    assert(find_bytes(r5, "Content-Encoding:") < 0);
    assert(find_bytes(r5, "too-short-body!!") >= 0);

    // 6. Non-compressible image/png skip
    var s6 = body_socket::connect(port);
    body_socket::send_bytes(s6, "GET /image HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip\r\nConnection: close\r\n\r\n");
    let r6 = read_until_closed(s6, 1024);
    let _ = silly_transport::close(s6);
    assert(find_bytes(r6, "Content-Encoding:") < 0);

    // 7. Cache-Control: no-transform skip
    var s7 = body_socket::connect(port);
    body_socket::send_bytes(s7, "GET /no-transform HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip\r\nConnection: close\r\n\r\n");
    let r7 = read_until_closed(s7, 1024);
    let _ = silly_transport::close(s7);
    assert(find_bytes(r7, "Content-Encoding:") < 0);

    assert(silly::compress_active_slots() == 0);
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
}

fn main() {
    test_h1_buffered_compression();
    test_h1_streaming_compression();
    test_h2_streaming_compression();
    test_h2_deferred_compression();
}
