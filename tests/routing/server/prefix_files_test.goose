namespace prefix_files_test;

import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import std;

import test_helpers.web.body_socket_fixture;
import test_helpers.web.connection_socket_fixture;

extern fn silly_metadata_fixture_create(output: u8[:]) -> i64;

extern fn silly_metadata_fixture_remove() -> i32;

enum Action {
    Files,
    Page,
    Decline,
}
struct App {
    mount: silly::FileMount,
    callbacks: i64 = 0,
    handlers: i64 = 0,
    transfers: i64 = 0,
}
struct Started {
}
struct Stopped {
    ok: bool
}
type Context = silly::Context<App, silly::StaticTransfer>;

fn handle(ctx: Context&, action: Action) {
    ctx.app.callbacks += 1;
    match action {
        Files => {
            silly::try_static_mount(ctx, ctx.app.mount);
        },
        Page => {
            ctx.text(200, ctx.request.target);
        },
        Decline => {
            ctx.decline();
        },
    }
}

fn lifecycle(app: App&, event: silly::Lifecycle<Action>) -> silly::HookResult {
    match event {
        Start _ => {
            assert(qput(Started {
                }));
        },
        HandlerFinished done => {
            app.handlers += 1;
            let data = done.completion.data;
            if data.selection == silly::CompletionSelection.NotFound {
                assert(data.status == 404);
                match done.completion.route {
                    NotFound => {
                    },
                    _ => {
                        assert(false);
                    },
                }
            } else {
                match done.completion.route {
                    Application action => {
                        if data.scope == 1 && (data.status != 200 || find(data.target, "index.html") >= 0) {
                            assert(action.route == Action.Files);
                        } else {
                            assert(action.route == Action.Page);
                        }
                    },
                    _ => {
                        assert(false);
                    },
                }
            }
        },
        TransferFinished done => {
            app.transfers += 1;
            assert(done.completion.data.transfer == silly::TransferOutcome.Delivered);
        },
        Stop _ => {
            assert(app.callbacks == 23);
            assert(app.handlers == 18);
            assert(app.transfers == 18);
            let pending = silly::pending_file_operations(app.mount.executor);
            assert(pending.ok);
            assert(pending.count == 0);
        },
    }
    return silly::HookResult.Ok;
}

thread_fn server(listener: i32, wake: i32, executor: silly::FileExecutor, root: silly::FileRoot) {
    var app = App {
        mount: silly::FileMount {
            executor: executor,
            root: root,
            gzip: false,
            ..
        },
    };
    var entries: silly::RouteEntry<Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.host("localhost") {
        local =>
        local.alias("localhost");
        local.prefix("/assets", [Action.Files, Action.Page]);
        local.prefix("/assets/nested", [Action.Page]);
        local.prefix("/missing", [Action.Files, Action.Decline]);
        local.prefix("/page", [Action.Page]);
    };
    router.host("second.test") {
        other =>
        other.alias("second.test");
        other.prefix("/assets", [Action.Page]);
    };
    let options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
        },
        limits: silly::Limits {
            body_bytes_max: 4096,
            output_bytes_max: 4096,
            ..
        },
        connections_max: 2,
        accepts_per_turn: 2,
        poll_timeout_ms: 10,
        ..
    };
    let result = silly::run_prepared_stream_server<Action, App, silly::StaticTransfer>(options,
        silly_transport::Descriptor {
            fd: listener
        }, silly_transport::Descriptor {
            fd: wake
        },
        silly::prepare(router), app, handle, silly::static_file_step, lifecycle);
    assert(qput(Stopped {
            ok: result.ok
        }));
}

fn exchange(port: i32, method: u8[:], path: u8[:]) -> u8[>..] {
    var socket = body_socket::connect(port);
    body_socket::send_bytes(socket, connection_socket::request(method, path, 1, "Connection: close\r\n"));
    let result = body_socket::receive_closed(socket);
    silly_transport::close(socket);
    return result;
}

fn run() {
    qlimit<Started>(1);
    qlimit<Stopped>(1);
    var path: u8[128] = [0; 128];
    let size = silly_metadata_fixture_create(path);
    assert(size > 0);
    var root = silly::open_file_root(path[..size]);
    assert(root.ok);
    var pool = silly::start_file_executor();
    assert(pool.ok);
    cancel_pending_case(pool.executor, root.root);
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let owner = thread_spawn(server, listener.descriptor.fd, wake.reader.fd, pool.executor, root.root);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let started, ready = qget<Started>(10000);
    assert(ready);
    connection_socket::exact(exchange(port, "GET", "/assets/index.html"), 1, 200, "<p>x</p>");
    connection_socket::exact(exchange(port, "HEAD", "/assets/index.html"), 1, 200, "");
    connection_socket::exact(exchange(port, "GET", "/assets/absent.txt?shade=blue"), 1, 200,
        "/assets/absent.txt?shade=blue");
    connection_socket::exact(exchange(port, "GET", "/missing/absent.txt"), 1, 404, "");
    let redirect = exchange(port, "GET", "/assets?shade=blue");
    connection_socket::exact(redirect, 1, 301, "");
    assert(find(redirect, "Location: /assets/?shade=blue\r\n") >= 0);
    let absolute = exchange(port, "GET", "http://localhost/assets?shade=blue");
    connection_socket::exact(absolute, 1, 301, "");
    assert(find(absolute, "Location: /assets/?shade=blue\r\n") >= 0);
    let method = exchange(port, "POST", "/assets/index.html");
    connection_socket::exact(method, 1, 405, "");
    assert(find(method, "Allow: GET, HEAD\r\n") >= 0);
    connection_socket::exact(exchange(port, "POST", "/assets/absent.txt"), 1, 200, "/assets/absent.txt");
    connection_socket::exact(exchange(port, "GET", "/page"), 1, 200, "/page");
    connection_socket::exact(exchange(port, "GET", "/assets/index.html/child"), 1, 500, "");
    metadata_and_host_cases(port);
    persistent_cases(port);
    h2_cases(port);
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    let stopped, done = qget<Stopped>(10000);
    assert(done);
    assert(stopped.ok);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
    assert(silly::stop_file_executor(pool.executor).ok);
    let deadline = body_socket::now() + 10000;
    while body_socket::now() < deadline {
        let finished = silly::finish_file_executor(pool.executor);
        assert(finished.error == 0);
        if finished.complete {
            break;
        }
        const fds: i32[1] = [-1];
        const interests: i32[1] = [0];
        var events: i32[1] = [0];
        silly_transport::poll(fds, interests, events, 1);
    }
    assert(silly::close_file_root(root.root).ok);
    assert(silly_metadata_fixture_remove() == 0);
}

fn::main() {
    prefix_files_test::run();
}

fn frame(socket: silly_transport::Descriptor, kind: u8, flags: u8, id: i64, payload: u8[:]) {
    var header: u8[>..] = [];
    assert(http2_wire::encode_frame_header(header, http2_wire::FrameHeader {
            payload_bytes: payload.len,
            kind: kind,
            flags: flags,
            stream_id: id,
        }, 9) == http2_wire::FrameError.None);
    body_socket::send_bytes(socket, header);
    body_socket::send_bytes(socket, payload);
}

fn add_field(fields: hpack::HpackFields&, name: u8[:], value: u8[:]) {
    fields.fields.push(hpack::HpackField {
            name_offset: fields.bytes.len,
            name_length: name.len,
            value_offset: fields.bytes.len + name.len,
            value_length: value.len,
        });
    fields.bytes.append(name);
    fields.bytes.append(value);
}

fn h2_request(socket: silly_transport::Descriptor, id: i64, path: u8[:]) {
    var fields = hpack::HpackFields {
    };
    add_field(fields, ":method", "GET");
    add_field(fields, ":scheme", "http");
    add_field(fields, ":authority", "localhost");
    add_field(fields, ":path", path);
    var encoded: u8[..32768] = [];
    assert(hpack::encode(fields, encoded, 32768) == hpack::HpackResult.Ok);
    frame(socket, 1, 5, id, encoded);
}

fn h2_cases(port: i32) {
    var socket = body_socket::connect(port);
    body_socket::send_bytes(socket, http2_wire::HTTP2_PREFACE);
    frame(socket, 4, 0, 0, "");
    h2_request(socket, 1, "/assets/index.html");
    h2_request(socket, 3, "/assets/absent.txt?shade=blue");
    var decoder = http2_wire::FrameDecoder {
    };
    var hp = hpack::HpackDecoder {
    };
    var bytes: u8[1024] = [0; 1024];
    var hit: u8[>..] = [];
    var miss: u8[>..] = [];
    var ended = 0;
    let deadline = body_socket::now() + 10000;
    while ended < 2 && body_socket::now() < deadline {
        body_socket::ready(socket, silly_transport::READ, deadline);
        let read = silly_transport::read(socket, bytes);
        if read.status != silly_transport::IoStatus.Ready {
            assert(read.status == silly_transport::IoStatus.WouldBlock
                || read.status == silly_transport::IoStatus.Interrupted);
            continue;
        }
        var offset: i64 = 0;
        while offset < read.count {
            let result = http2_wire::read_frame(decoder, bytes[offset..read.count]);
            offset += result.consumed_bytes;
            if result.error == http2_wire::FrameError.NeedMore {
                continue;
            }
            assert(result.error == http2_wire::FrameError.None);
            let head = result.frame.header;
            if head.kind == 4 && head.flags == 0 {
                frame(socket, 4, 1, 0, "");
            } else if head.kind == 1 {
                var fields = hpack::HpackFields {
                };
                assert(hpack::decode(hp, result.frame.payload, fields) == hpack::HpackResult.Ok);
                let first = fields.fields[0];
                assert(fields.bytes[first.value_offset..first.value_offset + first.value_length] == "200");
            } else if head.kind == 0 {
                if head.stream_id == 1 {
                    hit.append(result.frame.payload);
                } else if head.stream_id == 3 {
                    miss.append(result.frame.payload);
                }
            }
            if (head.kind == 0 || head.kind == 1) && (head.flags & 1) != 0 {
                ended += 1;
            }
        }
    }
    assert(ended == 2);
    assert(hit == "<p>x</p>");
    assert(miss == "/assets/absent.txt?shade=blue");
    silly_transport::close(socket);
}

fn persistent_cases(port: i32) {
    var socket = body_socket::connect(port);
    body_socket::send_bytes(socket, connection_socket::request("GET", "/assets/index.html"));
    connection_socket::exact(connection_socket::receive(socket), 1, 200, "<p>x</p>");
    body_socket::send_bytes(socket, connection_socket::request("GET", "/assets/absent.txt"));
    connection_socket::exact(connection_socket::receive(socket), 1, 200, "/assets/absent.txt");
    silly_transport::close(socket);
}

fn cancel_pending_case(executor: silly::FileExecutor, root: silly::FileRoot) {
    var entries: silly::RouteEntry<Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.prefix("/assets", [Action.Files, Action.Page]);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var app = App {
        mount: silly::FileMount {
            executor: executor,
            root: root,
            ..
        },
        ..
    };
    let request = silly::Request {
        method: "GET",
        target: "/assets/index.html",
        ..
    };
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        header_fields: fields,
        header_bytes: headers,
        output: output,
        ..
    };
    var slot = silly::StreamSlot<silly::StaticTransfer> {
    };
    var ctx = Context {
        request: request,
        response: response,
        app: app,
        stream_start: slot.start,
        ..
    };
    silly::dispatch_route(plan, ctx, handle);
    assert(app.callbacks == 1);
    assert(response.phase == silly::ResponsePhase.Empty);
    assert(slot.start.prefix_pending);
    assert(slot.start.prefix_file.token != 0);
    silly::cancel_stream_slot(slot, silly::static_file_step);
    assert(!slot.start.prefix_pending);
    assert(slot.start.prefix_file.token == 0);
    silly::cancel_stream_slot(slot, silly::static_file_step);
    assert(app.callbacks == 1);
}

fn metadata_and_host_cases(port: i32) {
    var socket = body_socket::connect(port);
    body_socket::send_bytes(socket, connection_socket::request("GET", "/assets/index.html", 1,
        "Range: bytes=1-2\r\nConnection: close\r\n"));
    let partial = body_socket::receive_closed(socket);
    connection_socket::exact(partial, 1, 206, "p>");
    assert(find(partial, "Content-Range: bytes 1-2/8\r\n") >= 0);
    silly_transport::close(socket);

    socket = body_socket::connect(port);
    body_socket::send_bytes(socket, connection_socket::request("GET", "/assets/index.html", 1,
        "If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\nConnection: close\r\n"));
    connection_socket::exact(body_socket::receive_closed(socket), 1, 304, "");
    silly_transport::close(socket);

    connection_socket::exact(exchange(port, "GET", "/assets/nested/item"), 1, 200, "/assets/nested/item");
    socket = body_socket::connect(port);
    body_socket::send_bytes(socket, str("GET /assets/index.html HTTP/1.1\r\nHost: second.test\r\n",
        "Connection: close\r\n\r\n"));
    connection_socket::exact(body_socket::receive_closed(socket), 1, 200, "/assets/index.html");
    silly_transport::close(socket);
}
