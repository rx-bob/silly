namespace route_host_runtime_propagation_test;

import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import std;

import test_helpers.web.body_socket_fixture;

let DEADLINE_MS = 10000;

enum ExecRoute {
    RootLane,
    ApiLane,
    WebLane,
    PrefixDecline,
    PrefixAccept,
}

struct ExecApp {
    lane: bool,
}

struct ExecEntered {
    route_id: i64,
    scope: i64,
}

struct ExecDone {
    ok: bool,
}

fn roundtrip(port: i32, raw: u8[:]) -> u8[>..] {
    var client = body_socket::connect(port);
    body_socket::send_bytes(client, raw);
    let response = body_socket::receive_closed(client);
    silly_transport::close(client);
    return response;
}

fn response_body(raw: u8[:]) -> const u8[:] {
    let sep = find(raw, "\r\n\r\n");
    assert(sep >= 0);
    return raw[sep + 4..];
}

fn exec_io_init(seed: i64, owner: silly::Owner) -> ExecApp {
    return ExecApp {
        lane: false,
    };
}

fn exec_lane_init(seed: i64, owner: silly::Owner) -> ExecApp {
    return ExecApp {
        lane: true,
    };
}

fn define_exec(router: silly::Router<ExecRoute>&, app: ExecApp&) {
    let lane_opt = silly::RouteOptions {
        execution: silly::ExecutionClass.Lane {
            index: 0
        },
        body_bytes_max: 8,
        ..
    };
    router.post("/lane/:id", ExecRoute.RootLane, lane_opt);
    router.host("api.example.com") {
        api =>
        api.alias("api.example.com");
        api.alias("alias.api.test");
        api.post("/lane/:id", ExecRoute.ApiLane, silly::RouteOptions {
                execution: silly::ExecutionClass.Lane {
                    index: 0
                },
                body_bytes_max: 4,
                ..
            });
    };
    router.host("web.example.com") {
        web =>
        web.alias("web.example.com");
        web.post("/lane/:id", ExecRoute.WebLane, silly::RouteOptions {
                execution: silly::ExecutionClass.Lane {
                    index: 0
                },
                body_bytes_max: 16,
                ..
            });
        web.prefix("/queued", [ExecRoute.PrefixDecline, ExecRoute.PrefixAccept], lane_opt);
    };
}

fn handle_exec(ctx: silly::Context<ExecApp, silly::NoStream> & , route: ExecRoute) {
    assert(ctx.app.lane);
    if route == ExecRoute.PrefixDecline {
        assert(ctx.request.target == "/queued/%69cons?mode=blue");
        ctx.decline();
    }
    assert(qput(ExecEntered {
            route_id: ctx.request.route_id,
            scope: ctx.request.host_selection.scope,
        }));
    if route == ExecRoute.PrefixAccept {
        assert(ctx.request.raw_suffix_start == 7);
        ctx.text(200, ctx.request.target);
        return;
    }
    let id = ctx.param("id");
    let body = str("host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
        "|route=", ctx.request.route_id, "|id=", id.value);
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, body) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn observe_exec(app: ExecApp&, event: silly::Lifecycle<ExecRoute>) -> silly::HookResult {
    match event {
        HandlerFinished done => {
            if done.completion.data.target == "/queued/%69cons?mode=blue" {
                match done.completion.route {
                    Application selected => {
                        assert(selected.route == ExecRoute.PrefixAccept);
                    },
                    _ => {
                        assert(false);
                    },
                }
            }
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

thread_fn exec_io_worker(start: silly::WorkerStart, seed: i64) {
    silly::run_runtime_worker<ExecRoute>(start, seed, exec_io_init, define_exec, handle_exec, observe_exec);
}

thread_fn exec_lane_worker(start: silly::LaneStart, seed: i64) {
    silly::run_executor_lane<ExecRoute>(start, seed, exec_lane_init, define_exec, handle_exec, observe_exec);
}

thread_fn run_exec_server(listener: i32, wake: i32) {
    let options = silly::RuntimeOptions {
        workers: 1,
        accept_queue_max: 4,
        worker: silly::WorkerOptions {
            limits: silly::Limits {
                body_bytes_max: 64,
                output_bytes_max: 256,
                ..
            },
            connections_max: 4,
            response_head_bytes_max: 512,
            buffer_bytes_max: 256 * 1024,
            work_bytes_per_turn: 64,
            accepts_per_turn: 4,
            poll_timeout_ms: 10,
            ..
        },
        executor: silly::ExecutorOptions {
            lanes: 1,
            queue_max: 8,
            outstanding_per_owner: 8,
            head_bytes_max: 1024,
            body_bytes_max: 64,
            response_head_bytes_max: 512,
            response_body_bytes_max: 256,
            task_timeout_ms: 5000,
            ..
        },
        ..
    };
    let result = silly::run_runtime_with_executor(options,
        silly_transport::Descriptor {
            fd: listener
        }, silly_transport::Descriptor {
            fd: wake
        }, 0, exec_io_worker, exec_lane_worker);
    assert(qput(ExecDone {
            ok: result.ok,
        }));
}

fn test_executor_propagation() {
    qlimit<ExecEntered>(16);
    qlimit<ExecDone>(1);
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let runtime = thread_spawn(run_exec_server, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let p = port.count as i32;

    let r1 = roundtrip(p,
        "POST /lane/abc HTTP/1.1\r\nHost: alias.api.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    assert(starts_with(r1, "HTTP/1.1 200 "));
    assert(response_body(r1) == "host=api.example.com|scope=1|route=1|id=abc");
    let e1, p1 = qget<ExecEntered>(DEADLINE_MS);
    assert(p1);
    assert(e1.route_id == 1);
    assert(e1.scope == 1);

    let r2 = roundtrip(p,
        "POST /lane/xyz HTTP/1.1\r\nHost: web.example.com\r\nContent-Length: 6\r\nConnection: close\r\n\r\n123456");
    assert(starts_with(r2, "HTTP/1.1 200 "));
    assert(response_body(r2) == "host=web.example.com|scope=2|route=2|id=xyz");
    let e2, p2 = qget<ExecEntered>(DEADLINE_MS);
    assert(p2);
    assert(e2.route_id == 2);
    assert(e2.scope == 2);

    check_prefix_lane(p);

    let r_413 = roundtrip(p,
        "POST /lane/bad HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 6\r\nConnection: close\r\n\r\n123456");
    assert(starts_with(r_413, "HTTP/1.1 413 "));
    let r_421 = roundtrip(p,
        "POST /lane/bad HTTP/1.1\r\nHost: unknown.example.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    assert(starts_with(r_421, "HTTP/1.1 421 "));
    let r_404 = roundtrip(p,
        "POST /missing HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    assert(starts_with(r_404, "HTTP/1.1 404 "));
    let _, extra = qpoll<ExecEntered>();
    assert(!extra);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    let done, present = qget<ExecDone>(DEADLINE_MS);
    assert(present);
    assert(done.ok);
    assert(thread_wait(runtime));
    silly_transport::close(wake.writer);
}

fn check_prefix_lane(port: i32) {
    let request = str("POST /queued/%69cons?mode=blue HTTP/1.1\r\nHost: web.example.com\r\n",
        "Content-Length: 2\r\nConnection: close\r\n\r\nok");
    let response = roundtrip(port, request);
    assert(starts_with(response, "HTTP/1.1 200 "));
    assert(response_body(response) == "/queued/%69cons?mode=blue");
    let entered, present = qget<ExecEntered>(DEADLINE_MS);
    assert(present);
    assert(entered.route_id == 3);
    assert(entered.scope == 2);
}

enum StreamRoute {
    ApiStream,
    WebStream,
}

struct StreamApp {
    finished_route: i64 = -1,
    finished_scope: i64 = -1,
}

struct StreamState {
    payload: u8[..128] = [],
    sent: bool = false,
}

struct StreamStopped {
    ok: bool,
    finished_route: i64,
    finished_scope: i64,
}

fn define_stream(router: silly::Router<StreamRoute>&) {
    router.host("api.example.com") {
        api =>
        api.alias("api.example.com");
        api.alias("alias.api.test");
        api.get("/stream/:id", StreamRoute.ApiStream);
    };
    router.host("web.example.com") {
        web =>
        web.alias("web.example.com");
        web.get("/stream/:id", StreamRoute.WebStream);
    };
}

fn handle_stream(ctx: silly::Context<StreamApp, StreamState> & , route: StreamRoute) {
    let id = ctx.param("id");
    var state = StreamState {
    };
    state.payload.append(str("host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
        "|route=", ctx.request.route_id, "|id=", id.value));
    assert(ctx.stream(200, state, silly::StreamOptions {
            content_type: "text/plain",
            pending_bytes_max: 128,
            ..
        }) == silly::ResponseError.None);
}

fn step_stream(state: StreamState&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    if event == silly::StreamEvent.Cancelled {
        return silly::StreamStep.Done;
    }
    if event == silly::StreamEvent.Ready && !state.sent {
        state.sent = true;
        assert(silly::append(out, state.payload));
        return silly::StreamStep.Chunk {
            flush: true,
            next: silly::Wake.After {
                delay_ms: 1
            },
        };
    }
    if state.sent {
        return silly::StreamStep.Done;
    }
    return silly::StreamStep.Wait {
        wake: silly::Wake.After {
            delay_ms: 1
        },
    };
}

fn observe_stream(app: StreamApp&, event: silly::Lifecycle<StreamRoute>) -> silly::HookResult {
    match event {
        TransferFinished done => {
            app.finished_route = done.completion.data.route_id;
            app.finished_scope = done.completion.data.scope;
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

thread_fn serve_stream(listener: i32, wake: i32) {
    var entries: silly::RouteEntry<StreamRoute>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<StreamRoute> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    define_stream(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var app = StreamApp {
    };
    let options = silly::ServerOptions {
        port: 0,
        limits: silly::Limits {
            body_bytes_max: 64,
            output_bytes_max: 256,
            ..
        },
        connections_max: 4,
        response_head_bytes_max: 512,
        buffer_bytes_max: 256 * 1024,
        work_bytes_per_turn: 64,
        accepts_per_turn: 4,
        poll_timeout_ms: 10,
        ..
    };
    let result = silly::run_prepared_stream_server<StreamRoute, StreamApp, StreamState>(options,
        silly_transport::Descriptor {
            fd: listener
        }, silly_transport::Descriptor {
            fd: wake
        }, plan, app, handle_stream, step_stream, observe_stream);
    assert(qput(StreamStopped {
            ok: result.ok,
            finished_route: app.finished_route,
            finished_scope: app.finished_scope,
        }));
}

fn test_stream_propagation() {
    qlimit<StreamStopped>(1);
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let worker = thread_spawn(serve_stream, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let p = port.count as i32;

    let r1 = roundtrip(p, "GET /stream/s1 HTTP/1.1\r\nHost: alias.api.test\r\nConnection: close\r\n\r\n");
    assert(starts_with(r1, "HTTP/1.1 200 "));
    assert(find(r1, "host=api.example.com|scope=1|route=0|id=s1") >= 0);

    let r2 = roundtrip(p, "GET /stream/s2 HTTP/1.1\r\nHost: web.example.com\r\nConnection: close\r\n\r\n");
    assert(starts_with(r2, "HTTP/1.1 200 "));
    assert(find(r2, "host=web.example.com|scope=2|route=1|id=s2") >= 0);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    let stopped, present = qget<StreamStopped>(DEADLINE_MS);
    assert(present);
    assert(stopped.ok);
    assert(stopped.finished_route == 1);
    assert(stopped.finished_scope == 2);
    assert(thread_wait(worker));
    silly_transport::close(wake.writer);
}

fn::main() {
    route_host_runtime_propagation_test::test_executor_propagation();
    route_host_runtime_propagation_test::test_stream_propagation();
    print("runtime host scope propagation test passed");
}
