namespace basic_app;

import os;
import std;

fn test_h2_observations() -> bool {
    var value: u8[>..] = [];
    return env("SILLY_H2_TEST_OBSERVATIONS", value) && value == "1";
}

fn h2_test_drain_mode() -> i64 {
    var value: u8[>..] = [];
    if env("SILLY_H2_TEST_DRAIN", value) {
        return if value == "positive" {
            1
        } else {
            2
        };
    }
    return 0;
}

fn h2_test_upgrade_enabled() -> bool {
    var value: u8[>..] = [];
    return !(env("SILLY_H2_TEST_UPGRADE", value) && value == "off");
}

fn h2_test_short_upgrade() -> bool {
    var value: u8[>..] = [];
    return env("SILLY_H2_TEST_UPGRADE", value) && value == "short";
}

fn test_http2_limits() -> silly::Http2Limits {
    var value: u8[>..] = [];
    env("SILLY_H2_TEST_LIMITS", value);
    if h2_test_drain_mode() == 1 {
        return silly::Http2Limits {
            graceful_shutdown_timeout_ms: 250,
            ..
        };
    }
    if value == "2" {
        return silly::Http2Limits {
            idle_timeout_ms: 250,
            ..
        };
    }
    if value == "5" {
        return silly::Http2Limits {
            max_streams: 4,
            max_running_requests: 1,
            max_streaming_requests: 1,
            input_window_bytes: 32768,
            ..
        };
    }
    if value == "3" {
        return silly::Http2Limits {
            max_streams: 4,
            max_running_requests: 2,
            max_streaming_requests: 1,
            input_window_bytes: 131072,
            ..
        };
    }
    if value == "1" || value == "6" || value == "7" {
        return silly::Http2Limits {
            max_streams: 4,
            max_running_requests: 2,
            max_streaming_requests: 1,
            input_window_bytes: 32768,
            ..
        };
    }
    return silly::Http2Limits {
    };
}

fn initialize_http2(seed: i64, owner: silly::Owner) -> silly::NoState {
    return silly::NoState {
    };
}

const HINT_FIELDS: silly::HeaderView[2] = [
    silly::HeaderView { name: "Link", value: "</a.css>; rel=preload; as=style" },
    silly::HeaderView { name: "Link", value: "</b.js>; rel=preload; as=script" }
];
const CONFIGURED_HINT_FIELDS: silly::HeaderView[1] = [
    silly::HeaderView { name: "Link", value: "</configured.css>; rel=preload; as=style" }
];

fn test_informational_selector() -> silly::SendInformational {
    var value: u8[>..] = [];
    env("SILLY_TEST_INFORMATIONAL", value);
    if value == "all" {
        return silly::SendInformational.All;
    }
    if value == "none" {
        return silly::SendInformational.None;
    }
    return silly::SendInformational.ExceptH1;
}

fn hint_gate_released() -> bool {
    var gate: u8[>..] = [];
    if !env("SILLY_TEST_HINT_GATE", gate) {
        return true;
    }
    return file_exists(gate);
}

fn wait_hint_gate() -> bool {
    for index in 400 {
        if hint_gate_released() {
            return true;
        }
        let fds: i32[1] = [-1];
        let interests: i32[1] = [0];
        var events: i32[1] = [0];
        silly_transport::poll(fds, interests, events, 10);
    }
    return false;
}

fn hint_route(ctx: Context&) {
    let offered = ctx.early_hints(HINT_FIELDS);
    if (ctx.request.target == "/hint-held" || ctx.request.target == "/hint-serialized") && offered == silly::InformationalResult.Accepted {
        if !wait_hint_gate() {
            ctx.text(500, "gate timeout");
            return;
        }
    }
    let empty_fields: silly::HeaderView[0] = [];
    ctx.informational(102, empty_fields);
    if ctx.request.target != "/hint-failed" {
        ctx.text(200, "hint-final");
    }
}

fn http2_routes(router: silly::Router<Route>&) {
    routes(router);
    router.get("/trailers", Route.Trailers);
    router.get("/empty-trailers", Route.EmptyTrailers);
    router.get("/large", Route.Stream);
    router.get("/pressure", Route.Stream);
    router.get("/hint", Route.Service);
    router.configure_early_hints(CONFIGURED_HINT_FIELDS);
    router.head("/hint", Route.Service);
    router.post("/hint-expect", Route.Service);
    router.get("/hint-failed", Route.Service);
    router.get("/hint-large", Route.Service);
    router.get("/hint-configured-final", Route.Health);
    router.configure_early_hints(CONFIGURED_HINT_FIELDS);
    http2_headers_routes(router);
}

fn http2_headers_routes(router: silly::Router<Route>&) {
    router.scope("/headers") {
        group =>
        group.policy = silly::RoutePolicy {
            head_from_get: true, ..
        };
        group.get("", Route.Service);
    };
}

fn large_hint_route(ctx: Context&) {
    let first: u8[8178] = ['a'; 8178];
    let second: u8[8178] = ['b'; 8178];
    let fields: silly::HeaderView[2] = [
        silly::HeaderView { name: "X-Note-A", value: first },
        silly::HeaderView { name: "X-Note-B", value: second }
    ];
    ctx.early_hints(fields);
    ctx.text(200, "hint-final");
}

fn http2_handle(ctx: Context&, route: Route) {
    if ctx.request.target == "/hint-large" {
        large_hint_route(ctx);
    } else if ctx.request.target == "/hint" || ctx.request.target == "/hint-held" || ctx.request.target == "/hint-serialized" || ctx.request.target == "/hint-expect" || ctx.request.target == "/hint-failed" {
        hint_route(ctx);
    } else if route == Route.Stream {
        if ctx.request.target == "/pressure" {
            assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
            let chunk: u8[4096] = ['x'; 4096];
            for index in 2048 {
                assert(silly::append_body(ctx.response, chunk) == silly::ResponseError.None);
            }
            assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
        } else {
            let payload: u8[131072] = ['x'; 131072];
            ctx.bytes(200, payload);
        }
    } else if route == Route.Service {
        let payload: u8[4] = [0, 1, 255, 42];
        ctx.bytes(200, payload);
        assert(silly::add_header(ctx.response, "Set-Cookie", "a=1") == silly::ResponseError.None);
        assert(silly::add_header(ctx.response, "Set-Cookie", "b=2") == silly::ResponseError.None);
    } else {
        handle(ctx, route);
    }
}

fn runtime_routes(router: silly::Router<Route>&, app: silly::NoState&) {
    http2_routes(router);
}

thread_fn http2_worker(start: silly::WorkerStart, seed: i64) {
    silly::run_runtime_worker<Route>(start, seed, initialize_http2, runtime_routes, http2_handle, lifecycle_tls);
}

fn http2_stream_routes(router: silly::Router<Route>&, app: silly::NoState&) {
    router.get("/healthz", Route.Health);
    router.get("/stream/:id", Route.Stream);
    router.get("/deferred", Route.Service);
    router.get("/hint-deferred", Route.Service);
    router.configure_early_hints(CONFIGURED_HINT_FIELDS);
    router.get("/trailers", Route.Trailers);
    router.get("/empty-trailers", Route.EmptyTrailers);
    router.get("/stream-trailers", Route.StreamTrailers);
    router.post("/echo", Route.CreateWorkspace, silly::RouteOptions {
            body: silly::BodyMode.Streamed,
            body_bytes_max: 8 * 1024 * 1024,
            ..
        });
}

fn http2_stream_handle(ctx: silly::Context<silly::NoState, StreamState> & , route: Route) {
    if route == Route.CreateWorkspace {
        ctx.stream_input(200, StreamState {
                echo: true,
                ..
            }, silly::StreamOptions {
                pending_bytes_max: 1024,
                ..
            });
    } else if route == Route.Service {
        assert(ctx.stream(200, StreamState {
                payload: "deferred",
                deferred: true,
                hint_gate: ctx.request.target == "/hint-deferred",
                ..
            }) == silly::ResponseError.None);
        let sink = ctx.stream_start;
        if sink {
            sink.defer_headers = true;
        }
    } else {
        handle_tls(ctx, route);
    }
}

fn http2_stream_step(state: StreamState&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    if state.echo {
        match event {
            Ready => {
                return silly::StreamStep.Wait {
                    wake: silly::Wake.Input
                };
            },
            Input chunk => {
                assert(silly::append(out, chunk.bytes));
                return silly::StreamStep.Chunk {
                    flush: true,
                    next: silly::Wake.Input
                };
            },
            InputEnd => {
                return silly::StreamStep.Done;
            },
            Cancelled => {
                return silly::StreamStep.Done;
            },
            InputFailed failure => {
                return silly::StreamStep.Failed {
                    reason: failure.reason
                };
            },
        }
    }
    if state.hint_gate && !state.metadata_sent && event == silly::StreamEvent.Ready {
        if !state.hint_sent {
            out.early_hints(HINT_FIELDS);
            state.hint_sent = true;
        }
        if !hint_gate_released() {
            return silly::StreamStep.Wait { wake: silly::Wake.After { delay_ms: 10 } };
        }
    }
    if state.deferred && !state.metadata_sent && event == silly::StreamEvent.Ready {
        let metadata = out.metadata;
        guard metadata else {
            return silly::StreamStep.Failed {
                reason: silly::StreamError.InvalidStep
            };
        }
        metadata.ready = true;
        metadata.status = 200;
        metadata.representation_length = state.payload.len;
        state.metadata_sent = true;
        return silly::StreamStep.Wait {
            wake: silly::Wake.After {
                delay_ms: 10
            }
        };
    }
    return step_tls(state, event, out);
}

fn executor_routes(router: silly::Router<Route>&, app: silly::NoState&) {
    let options = silly::RouteOptions {
        execution: silly::Execution.Lane {
            index: 0
        },
        ..
    };
    router.get("/trailers", Route.Trailers, options);
    router.get("/empty-trailers", Route.EmptyTrailers, options);
    router.get("/healthz", Route.Health);
    router.get("/large", Route.Stream);
    router.get("/pressure", Route.Stream);
    router.get("/hint", Route.Service, options);
    router.get("/hint-held", Route.Service, options);
    router.configure_early_hints(CONFIGURED_HINT_FIELDS);
    router.get("/hint-serialized", Route.Service, silly::RouteOptions { execution: silly::Execution.Serialized { lane: "hints" } });
    http2_headers_routes(router);
    router.post("/api/workspaces", Route.CreateWorkspace, silly::RouteOptions {
            execution: silly::Execution.Lane {
                index: 0
            },
            ..
        });
}

thread_fn http2_executor_worker(start: silly::WorkerStart, seed: i64) {
    silly::run_runtime_worker<Route>(start, seed, initialize_http2, executor_routes, http2_handle, lifecycle_tls);
}

thread_fn http2_lane(start: silly::LaneStart, seed: i64) {
    silly::run_executor_lane<Route>(start, seed, initialize_http2, executor_routes, http2_handle, lifecycle_tls);
}

fn run_http2_executor(port: i32, protocols: silly::ListenerProtocols,
    context: silly_tls::Context, signal_token: i64 = 0) -> silly::ServerResult {
    var listener = silly_transport::listen("127.0.0.1", port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    let result = silly::run_runtime_with_executor(silly::RuntimeOptions {
            signal_token: signal_token,
            listener_protocols: [protocols, silly::ListenerProtocols.Http1, silly::ListenerProtocols.Http1,
            silly::ListenerProtocols.Http1],
            listener_tls_context: [context.handle, 0, 0, 0],
            worker: silly::WorkerOptions {
                send_informational: test_informational_selector(),
                http2_test_observations: test_h2_observations(),
                handshakes_max: 4,
                ..
            },
            executor: silly::ExecutorOptions {
                serialized_name: "hints",
                lanes: 1,
                outstanding_per_owner: if test_informational_selector() == silly::SendInformational.All { 1 } else { 8 },
                ..
            },
            ..
        }, listener.descriptor, wake.reader, 0, http2_executor_worker, http2_lane);
    silly_transport::close(wake.writer);
    return result;
}

fn run_http2(argv: u8[:][:]) {
    assert(argv.len == 3 || argv.len == 5);
    let port = parse_port(argv[2]);
    let secure = argv.len == 5;
    let context = if secure {
        silly_tls::prepare(argv[3], argv[4])
    } else {
        silly_tls::Context {
        }
    };
    assert(!secure || context.handle != 0);
    var signals = silly::SignalAdapter {
    };
    if h2_test_drain_mode() != 0 {
        signals = silly::install_shutdown_signals();
        assert(signals.ok);
    }
    let protocols: silly::ListenerProtocols = if argv[1] == "http2-test-h1" {
        silly::ListenerProtocols.Http1
    } else {
        silly::ListenerProtocols.Http1AndHttp2 {
            tls_provider: if secure {
                silly_tls::dispatch_http2()
            } else {
                0
            },
            allow_h2c_upgrade: h2_test_upgrade_enabled(),
            limits: test_http2_limits(),
        }
    };
    let result = if argv[1] == "http2-stream" {
        var app = silly::NoState {
        };
        silly::serve<Route, silly::NoState, StreamState>(silly::ServerOptions {
                send_informational: test_informational_selector(),
                protocols: protocols,
                http2_test_observations: test_h2_observations(),
                tls_context: context.handle,
                port: port,
                handshakes_max: 4,
                poll_timeout_ms: 1000,
                ..
            }, app, http2_stream_routes, http2_stream_handle, http2_stream_step, lifecycle_tls)
    } else if argv[1] == "http2-runtime-executor" {
        run_http2_executor(port, protocols, context, signals.token)
    } else if argv[1] == "http2-runtime" {
        silly::serve_runtime("127.0.0.1", port, silly::RuntimeOptions {
                signal_token: signals.token,
                listener_protocols: [protocols, silly::ListenerProtocols.Http1, silly::ListenerProtocols.Http1,
                silly::ListenerProtocols.Http1],
                listener_tls_context: [context.handle, 0, 0, 0],
                worker: silly::WorkerOptions {
                    send_informational: test_informational_selector(),
                    http2_test_observations: test_h2_observations(),
                    handshakes_max: 4,
                    ..
                },
                ..
            }, 0, http2_worker)
    } else {
        run_http2_direct(port, protocols, context, signals.token)
    };
    if signals.ok {
        assert(silly::uninstall_shutdown_signals(signals));
    }
    if secure {
        silly_tls::free_context(context);
    }
    if !result.ok {
        exit(1);
    }
}

fn run_http2_direct(port: i32, protocols: silly::ListenerProtocols,
    context: silly_tls::Context, signal_token: i64 = 0) -> silly::ServerResult {
    var options = silly::ServerOptions {
        send_informational: test_informational_selector(),
        protocols: protocols,
        http2_test_observations: test_h2_observations(),
        tls_context: context.handle,
        port: port,
        handshakes_max: 4,
        poll_timeout_ms: 1000,
        ..
    };
    if h2_test_short_upgrade() {
        options.work_bytes_per_turn = 24;
    }
    var budget_mode: u8[>..] = [];
    env("SILLY_H2_TEST_LIMITS", budget_mode);
    if budget_mode == "6" || budget_mode == "7" {
        let required = silly::server_required_buffer_bytes(options);
        assert(required.ok);
        options.buffer_bytes_max = required.bytes;
        if budget_mode == "6" {
            options.buffer_bytes_max -= 1;
        }
    }
    if signal_token != 0 {
        return run_http2_direct_signal(options, signal_token);
    }
    return silly::serve<Route>(options, http2_routes, http2_handle);
}

fn run_http2_shared(argv: u8[:][:]) {
    assert(argv.len == 6);
    let h2_port = parse_port(argv[2]);
    let h1_port = parse_port(argv[5]);
    let context = silly_tls::prepare(argv[3], argv[4]);
    assert(context.handle != 0);
    var h2 = silly_transport::listen("127.0.0.1", h2_port, 128);
    var h1 = silly_transport::listen("127.0.0.1", h1_port, 128);
    var wake = silly_transport::wake_pair();
    assert(h2.status == silly_transport::IoStatus.Ready);
    assert(h1.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    var listeners: silly_transport::Descriptor[2] = [h2.descriptor, h1.descriptor];
    var mode: u8[>..] = [];
    env("SILLY_H2_TEST_LIMITS", mode);
    let mixed = mode == "4";
    let second: silly::ListenerProtocols = if mixed {
        silly::ListenerProtocols.Http1AndHttp2 {
            tls_provider: silly_tls::dispatch_http2(),
            limits: silly::Http2Limits {
                max_streams: 4,
                input_window_bytes: 32768,
                ..
            },
        }
    } else {
        silly::ListenerProtocols.Http1
    };
    let result = silly::run_runtime_listeners(silly::RuntimeOptions {
            listener_protocols: [silly::ListenerProtocols.Http1AndHttp2 {
                tls_provider: silly_tls::dispatch_http2()
            },
            second, silly::ListenerProtocols.Http1, silly::ListenerProtocols.Http1],
            listener_tls_provider: [0, if mixed {
                0
            } else {
                silly_tls::dispatch()
            }, 0, 0],
            listener_tls_context: [context.handle, context.handle, 0, 0],
            worker: silly::WorkerOptions {
                send_informational: test_informational_selector(),
                http2_test_observations: test_h2_observations(),
                handshakes_max: 4,
                ..
            },
            ..
        }, listeners, wake.reader, 0, http2_worker);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    if !result.ok {
        exit(1);
    }
}

thread_fn test_direct_signal(token: i64, wake: i32) {
    let fds: i32[1] = [-1];
    let interests: i32[1] = [0];
    var events: i32[1] = [0];
    while !silly::shutdown_signal_requested(token) {
        silly_transport::poll(fds, interests, events, 20);
    }
    silly_transport::notify(silly_transport::Descriptor {
            fd: wake
        });
}

fn run_http2_direct_signal(options: silly::ServerOptions, signal_token: i64) -> silly::ServerResult {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: options.route_limits,
        ..
    };
    http2_routes(router);
    let plan = silly::prepare(router);
    var listener = silly_transport::listen("127.0.0.1", options.port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    let monitor = thread_spawn(test_direct_signal, signal_token, wake.writer.fd);
    let result = silly::run_prepared_server(options, listener.descriptor, wake.reader, plan, http2_handle);
    if result.ok {
        assert(thread_wait(monitor));
    }
    silly_transport::close(wake.writer);
    return result;
}
