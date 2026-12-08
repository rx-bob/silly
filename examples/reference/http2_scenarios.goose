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
    silly::HeaderView {
        name: "Link",
        value: "</a.css>; rel=preload; as=style"
    },
    silly::HeaderView {
        name: "Link",
        value: "</b.js>; rel=preload; as=script"
    }
];
const CONFIGURED_HINT_FIELDS: silly::HeaderView[1] = [
    silly::HeaderView {
        name: "Link",
        value: "</configured.css>; rel=preload; as=style"
    }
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
    if (ctx.request.target == "/hint-held" || ctx.request.target == "/hint-serialized")
        && offered == silly::InformationalResult.Accepted {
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

fn test_server_timing_enabled() -> bool {
    var enabled: u8[>..] = [];
    return env("SILLY_TEST_SERVER_TIMING", enabled) && enabled == "1";
}

fn test_server_timing_routes(router: silly::Router<Route>&) {
    if !test_server_timing_enabled() {
        return;
    }
    router.server_timing(silly::ServerTiming.On);
    router.get("/timing-hint-trailers", Route.Service);
    router.get("/timing-fragmented-trailer", Route.Health);
    router.scope("/timing-enforce") {
        group =>
        group.server_timing(silly::ServerTiming.Enforce);
        group.get("", Route.Health);
        group.get("/empty", Route.Health);
        group.head("", Route.Health);
        group.get("/204", Route.Health);
        group.get("/205", Route.Health);
        group.get("/304", Route.Health);
    };
    router.scope("/timing-off") {
        group =>
        group.server_timing(silly::ServerTiming.Off);
        group.get("", Route.Health);
    };
    var host_mode: u8[>..] = [];
    if env("SILLY_TEST_TIMING_HOST", host_mode) && host_mode == "1" {
        router.alias("localhost");
        router.alias("127.0.0.1");
        router.host("timed") {
            api =>
            api.alias("timed.silly.test");
            api.error_policy(7);
            api.server_timing(silly::ServerTiming.Enforce);
            api.request_errors(silly::RequestErrorLog.Off);
            api.cors(silly::CorsPolicy {
                origin: "https://client.test",
                ..
            });
            api.policy = silly::RoutePolicy {
                method_not_allowed: true,
                ..
            };
            api.get("/ok", Route.Health);
            api.post("/tiny", Route.CreateWorkspace, silly::RouteOptions {
                body_bytes_max: 1,
                ..
            });
            api.scope("/quiet") {
                quiet =>
                quiet.server_timing(silly::ServerTiming.Off);
                quiet.get("", Route.Health);
            };
        };
    }
}

fn http2_routes(router: silly::Router<Route>&) {
    test_server_timing_routes(router);
    routes(router);
    test_status_mount(router);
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
        silly::HeaderView {
            name: "X-Note-A",
            value: first
        },
        silly::HeaderView {
            name: "X-Note-B",
            value: second
        }
    ];
    ctx.early_hints(fields);
    ctx.text(200, "hint-final");
}

fn timing_empty_status(target: u8[:]) -> i32 {
    return if target == "/timing-enforce/empty" {
        200
    } else if target == "/timing-enforce/204" {
        204
    } else if target == "/timing-enforce/205" {
        205
    } else if target == "/timing-enforce/304" {
        304
    } else {
        0
    };
}

fn http2_handle(ctx: Context&, route: Route) {
    let empty = timing_empty_status(ctx.request.target);
    if empty != 0 {
        ctx.respond_empty(empty);
    } else if ctx.request.target == "/timing-fragmented-trailer" {
        ctx.text(200, "ok");
        let large: u8[16360] = ['x'; 16360];
        ctx.trailer("X-Large", large);
    } else if ctx.request.target == "/timing-hint-trailers" {
        ctx.early_hints(HINT_FIELDS);
        ctx.text(200, "hint-trailers");
        ctx.trailer("X-Job-Result", "ready");
    } else if ctx.status_view != silly::StatusView.None {
        test_status_handler(ctx);
    } else if ctx.request.target == "/hint-large" {
        large_hint_route(ctx);
    } else if ctx.request.target == "/hint" || ctx.request.target == "/hint-held"
        || ctx.request.target == "/hint-serialized" || ctx.request.target == "/hint-expect"
        || ctx.request.target == "/hint-failed" {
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
    test_server_timing_routes(router);
    test_status_mount(router);
    router.get("/healthz", Route.Health);
    router.get("/stream/:id", Route.Stream);
    router.get("/deferred", Route.Service);
    if test_server_timing_enabled() {
        router.scope("/timing-enforce") {
            group =>
            group.get("/deferred", Route.Service);
            group.get("/missing-stream", Route.Service);
        };
    }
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
    let empty = timing_empty_status(ctx.request.target);
    if empty != 0 {
        ctx.respond_empty(empty);
    } else if ctx.request.target == "/timing-hint-trailers" {
        ctx.early_hints(HINT_FIELDS);
        ctx.text(200, "hint-trailers");
        ctx.trailer("X-Job-Result", "ready");
    } else if ctx.status_view != silly::StatusView.None {
        test_status_handler(ctx);
    } else if route == Route.CreateWorkspace {
        ctx.stream_input(200, StreamState {
                echo: true,
                ..
            }, silly::StreamOptions {
                pending_bytes_max: 1024,
                ..
            });
    } else if route == Route.Service {
        let status: i32 = if ctx.request.target == "/timing-enforce/missing-stream" {404} else {200};
        assert(ctx.stream(status, StreamState {
                payload: "deferred",
                deferred: true,
                status: status,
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
            return silly::StreamStep.Wait {
                wake: silly::Wake.After {
                    delay_ms: 10
                }
            };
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
        metadata.status = state.status;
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
    test_server_timing_routes(router);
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
    router.get("/hint-serialized", Route.Service, silly::RouteOptions {
            execution: silly::Execution.Serialized {
                lane: "hints"
            }
        });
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

// This reference fixture binds only to loopback. Status is explicitly opt-in.
fn test_status_mount(router: silly::Router<Route>&) {
    var value: u8[>..] = [];
    if env("SILLY_STATUS_TEST", value) {
        router.status("/server-status", Route.Service, silly::StatusOptions {
                duration_stats: value == "timed",
                ..
            });
    }
}

fn test_status_handler<A, S>(ctx: silly::Context<A, S> & ) {
    let auth = ctx.header("X-Test-Admin");
    if !auth.present || auth.value != "status-fixture" {
        ctx.respond_text(403, "denied");
        return;
    }
    ctx.serve_status();
}
