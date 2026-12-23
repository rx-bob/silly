import silly from "../../..";
import test_helpers from "../../support/shared";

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

fn handle(ctx: silly::Context<App, StreamState> & , route: Route) {
    let bypass = ctx.request.target == "/bypass";
    let state = StreamState {
        sent_chunks: 0,
        total_chunks: if ctx.request.target == "/slow" {
            64
        } else {
            8
        },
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
    router.get("/stream", Route {
        kind: 0,
    });
    router.get("/slow", Route {
        kind: 1,
    });
    router.get("/bypass", Route {
        kind: 2,
    });
    var plan = silly::prepare(router);
    var app = App {
    };
    let _ = silly::run_prepared_stream_server<Route, App, StreamState>(
        options,
        silly_transport::Descriptor {
            fd: listener_fd,
        },
        silly_transport::Descriptor {
            fd: wake_fd,
        },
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
    let cap = if max_chunk > 0 && max_chunk < 1024 {
        max_chunk
    } else {
        1024
    };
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
