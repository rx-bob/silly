// Multi-listener HTTP/HTTPS virtual-host, streaming, and legacy unscoped integration fixture.
namespace virtual_hosts_fixture;

import quill from "../../../vendors/quill";
import silly from "../../../";
import tls from "../../../tls";

import os;
import std;

enum MixedRoute {
    ApiHealth,
    ApiUpload,
    ApiLane,
    WebHealth,
    WebOnly,
    WebLane,
    AdminHealth,
    AdminStatus,
}

struct MixedConfig {
    http_port: i32,
    https_port: i32,
    tls_http_default: bool,
}

struct MixedApp {
    config: MixedConfig,
    is_lane: bool,
}

enum StreamRoute {
    ApiStream,
    WebStream,
}

struct StreamApp {
    unused: i64,
}

struct StreamState {
    payload: u8[..128] = [],
    sent: bool = false,
}

fn parse_i32(text: u8[:]) -> i32 {
    var value: i32 = 0;
    for digit in text {
        assert(digit >= '0');
        assert(digit <= '9');
        value = value * 10 + (digit - '0');
    }
    return value;
}

fn parse_default(text: u8[:]) -> i64 {
    if text == "-1" {
        return -1;
    }
    return parse_i32(text);
}

fn init_mixed_io(seed: MixedConfig, owner: silly::Owner) -> MixedApp {
    return MixedApp {
        config: seed,
        is_lane: false,
    };
}

fn init_mixed_lane(seed: MixedConfig, owner: silly::Owner) -> MixedApp {
    return MixedApp {
        config: seed,
        is_lane: true,
    };
}

fn define_mixed(router: silly::Router<MixedRoute>&, app: MixedApp&) {
    let lane_api = silly::RouteOptions {
        execution: silly::ExecutionClass.Lane {
            index: 0,
        },
        body_bytes_max: 8,
        ..
    };
    let lane_web = silly::RouteOptions {
        execution: silly::ExecutionClass.Lane {
            index: 0,
        },
        body_bytes_max: 16,
        ..
    };
    router.host("api") {
        api =>
        api.policy = silly::RoutePolicy {
            method_not_allowed: true,
            automatic_options: true,
            ..
        };
        api.get("/health", MixedRoute.ApiHealth);
        api.post("/upload", MixedRoute.ApiUpload, silly::RouteOptions {
                body_bytes_max: 8,
                ..
            });
        api.post("/lane/:id", MixedRoute.ApiLane, lane_api);
    };
    router.host("web") {
        web =>
        web.get("/health", MixedRoute.WebHealth);
        web.get("/only-web", MixedRoute.WebOnly);
        web.post("/lane/:id", MixedRoute.WebLane, lane_web);
    };
    router.host("admin") {
        admin =>
        admin.get("/health", MixedRoute.AdminHealth);
        admin.get("/admin/status", MixedRoute.AdminStatus);
    };
    router.bind_host(0, "api", "api.silly.test");
    router.bind_host(0, "api", str("port.silly.test:", app.config.http_port));
    router.bind_host(0, "web", "web.silly.test");
    router.bind_host(1, "api", "api.silly.test");
    router.bind_host(1, "api", "alt.silly.test");
    router.bind_host(1, "web", "web.silly.test");
    if app.config.tls_http_default {
        router.bind_default_host(1, "web");
    }
    router.bind_host(2, "admin", "admin.silly.test");
    router.bind_default_host(2, "admin");
}

fn handle_mixed(ctx: silly::Context<MixedApp, silly::NoStream> & , route: MixedRoute) {
    let body = match route {
        ApiHealth => {
            str("api-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope)
        },
        ApiUpload => {
            var n: i64 = -1;
            match silly::body_view(ctx.request) {
                Available b => {
                    n = b.bytes.len;
                },
                Failed err => {
                    n = -1;
                },
            }
            str("api-upload|len=", n)
        },
        ApiLane => {
            assert(ctx.app.is_lane);
            let id = ctx.param("id");
            str("api-lane|id=", id.value, "|listener=", ctx.request.listener_id,
                "|scope=", ctx.request.host_selection.scope)
        },
        WebHealth => {
            str("web-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope)
        },
        WebOnly => {
            str("web-only|listener=", ctx.request.listener_id)
        },
        WebLane => {
            assert(ctx.app.is_lane);
            let id = ctx.param("id");
            str("web-lane|id=", id.value, "|listener=", ctx.request.listener_id,
                "|scope=", ctx.request.host_selection.scope)
        },
        AdminHealth => {
            str("admin-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope)
        },
        AdminStatus => {
            str("admin-secret|listener=", ctx.request.listener_id)
        },
    };
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, body) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn observe_mixed(app: MixedApp&, event: silly::Lifecycle<MixedRoute>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

thread_fn mixed_io_worker(start: silly::WorkerStart, seed: MixedConfig) {
    silly::run_runtime_worker<MixedRoute>(start, seed, init_mixed_io, define_mixed, handle_mixed, observe_mixed);
}

thread_fn mixed_lane_worker(start: silly::LaneStart, seed: MixedConfig) {
    silly::run_executor_lane<MixedRoute>(start, seed, init_mixed_lane, define_mixed, handle_mixed, observe_mixed);
}

fn build_sni_context(leaf0_cert: u8[:], leaf0_key: u8[:], leaf1_cert: u8[:],
    leaf1_key: u8[:], fallback: i64) -> silly_tls::Context {
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: leaf0_cert,
            key: leaf0_key,
        },
        silly_tls::Certificate {
            chain: leaf1_cert,
            key: leaf1_key,
        },
    ];
    var bindings: silly_tls::Binding[3] = [
        silly_tls::Binding {
            name: "api.silly.test",
            certificate: 0,
        },
        silly_tls::Binding {
            name: "alt.silly.test",
            certificate: 0,
        },
        silly_tls::Binding {
            name: "web.silly.test",
            certificate: 1,
        },
    ];
    let certs = silly_tls::Certificates {
        credentials: credentials,
        bindings: bindings,
        default: fallback,
    };
    let context, error = silly_tls::prepare_certificates(certs, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn run_mixed_mode(argv: u8[:][:]) {
    assert(argv.len == 11);
    let http_port = parse_i32(argv[2]);
    let https_port = parse_i32(argv[3]);
    let admin_port = parse_i32(argv[4]);
    let sni_default = parse_default(argv[9]);
    let tls_http_default = parse_i32(argv[10]) != 0;
    let context = build_sni_context(argv[5], argv[6], argv[7], argv[8], sni_default);

    var l_http = silly_transport::listen("0.0.0.0", http_port, 128);
    var l_https = silly_transport::listen("127.0.0.1", https_port, 128);
    var l_admin = silly_transport::listen("127.0.0.1", admin_port, 128);
    var wake = silly_transport::wake_pair();
    assert(l_http.status == silly_transport::IoStatus.Ready);
    assert(l_https.status == silly_transport::IoStatus.Ready);
    assert(l_admin.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);

    var listeners: silly_transport::Descriptor[3] = [
        l_http.descriptor,
        l_https.descriptor,
        l_admin.descriptor,
    ];
    let options = silly::RuntimeOptions {
        listener_tls_provider: [0, silly_tls::dispatch(), 0, 0],
        listener_tls_context: [0, context.handle, 0, 0],
        workers: 1,
        accept_queue_max: 8,
        connections_max: 64,
        worker: silly::WorkerOptions {
            limits: silly::Limits {
                body_bytes_max: 64,
                output_bytes_max: 256,
                ..
            },
            connections_max: 16,
            handshakes_max: 8,
            handshake_timeout_ms: 2000,
            poll_timeout_ms: 10,
            ..
        },
        executor: silly::ExecutorOptions {
            lanes: 1,
            queue_max: 16,
            outstanding_per_owner: 16,
            head_bytes_max: 2048,
            body_bytes_max: 64,
            response_head_bytes_max: 512,
            response_body_bytes_max: 512,
            task_timeout_ms: 5000,
            ..
        },
        ..
    };
    let seed = MixedConfig {
        http_port: http_port,
        https_port: https_port,
        tls_http_default: tls_http_default,
    };
    let result = silly::run_runtime_listeners_with_executor(options, listeners, wake.reader, seed,
        mixed_io_worker, mixed_lane_worker);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    assert(result.ok);
}

fn handle_stream(ctx: silly::Context<StreamApp, StreamState> & , route: StreamRoute) {
    let id = ctx.param("id");
    let tag = match route {
        ApiStream => {
            "api-stream"
        },
        WebStream => {
            "web-stream"
        },
    };
    var state = StreamState {
    };
    state.payload.append(str(tag, "|host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
        "|id=", id.value));
    assert(ctx.stream(200, state, silly::StreamOptions {
            content_type: "text/plain",
            pending_bytes_max: 256,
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
                delay_ms: 1,
            },
        };
    }
    if state.sent {
        return silly::StreamStep.Done;
    }
    return silly::StreamStep.Wait {
        wake: silly::Wake.After {
            delay_ms: 1,
        },
    };
}

fn observe_stream(app: StreamApp&, event: silly::Lifecycle<StreamRoute>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn run_stream_mode(argv: u8[:][:]) {
    assert(argv.len == 7);
    let port = parse_i32(argv[2]);
    let context = build_sni_context(argv[3], argv[4], argv[5], argv[6], 1);

    var entries: silly::RouteEntry<StreamRoute>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<StreamRoute> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.host("api") {
        api =>
        api.alias("api.silly.test");
        api.get("/stream/:id", StreamRoute.ApiStream);
    };
    router.host("web") {
        web =>
        web.alias("web.silly.test");
        web.get("/stream/:id", StreamRoute.WebStream);
    };
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    var listener = silly_transport::listen("127.0.0.1", port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);

    var app = StreamApp {
        unused: 0,
    };
    let options = silly::ServerOptions {
        tls_provider: silly_tls::dispatch(),
        tls_context: context.handle,
        port: port,
        handshakes_max: 8,
        handshake_timeout_ms: 2000,
        ..
    };
    let result = silly::run_prepared_stream_server<StreamRoute, StreamApp, StreamState>(options,
        listener.descriptor, wake.reader, plan, app, handle_stream, step_stream, observe_stream);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    assert(result.ok);
}

fn handle_legacy(state: silly::NoState&, ctx: silly::Context<silly::NoState, silly::NoStream> & ) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, str("legacy-ok|", ctx.request.target)) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn run_legacy_mode(argv: u8[:][:]) {
    assert(argv.len == 3);
    let port = parse_i32(argv[2]);
    var listener = silly_transport::listen("127.0.0.1", port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    let options = silly::ServerOptions {
        port: port,
        ..
    };
    var state = silly::NoState {
    };
    let result = silly::run_server_state(options, listener.descriptor, wake.reader, state, handle_legacy);
    silly_transport::close(wake.writer);
    assert(result.ok);
}

fn::main() {
    let argv = args();
    assert(argv.len >= 2);
    if argv[1] == "mixed" {
        virtual_hosts_fixture::run_mixed_mode(argv);
    } else if argv[1] == "stream" {
        virtual_hosts_fixture::run_stream_mode(argv);
    } else if argv[1] == "legacy" {
        virtual_hosts_fixture::run_legacy_mode(argv);
    } else {
        assert(false);
    }
}
