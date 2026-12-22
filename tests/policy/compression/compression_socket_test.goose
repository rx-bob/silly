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

fn main() {
    test_h1_streaming_compression();
}
