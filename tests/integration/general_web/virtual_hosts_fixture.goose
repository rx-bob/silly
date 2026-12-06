// Multi-listener HTTP/HTTPS virtual-host, streaming, and legacy unscoped integration fixture.
namespace virtual_hosts_fixture;

import quill from "../../../vendors/quill";
import silly from "../../../";
import tls from "../../../tls";
import tls_hosts from "../../../tls/hosts";

import os;
import std;

extern fn silly_tls_rpk_supported() -> i64;

enum MixedRoute {
    ApiHealth,
    ApiWorker,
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
    https2_port: i32,
    tls_http_default: bool,
    switched_alias: bool,
    rpk_example_names: bool,
}

struct MixedHostTable {
    rows: silly::HostDeclaration[5],
}

const MIXED_TLS_IDENTITIES: silly_tls::HostIdentity[3] = [
    silly_tls::HostIdentity {
        listener_id: 1,
        scope: "api",
        certificate: 0,
    },
    silly_tls::HostIdentity {
        listener_id: 1,
        scope: "web",
        certificate: 1,
    },
    silly_tls::HostIdentity {
        listener_id: 2,
        scope: "web",
        certificate: 0,
    },
];

fn mixed_api_alias(switched_alias: bool, rpk_example_names: bool) -> const u8[:] {
    if rpk_example_names {
        return "ALT.EXAMPLE.COM.";
    }
    if switched_alias {
        return "switched.silly.test";
    }
    return "ALT.SILLY.TEST.";
}

fn mixed_host_table(switched_alias: bool, rpk_example_names: bool) -> MixedHostTable {
    return MixedHostTable {
        rows: [
            silly::HostDeclaration {
                listener_id: 1,
                scope: "api",
                authority: if rpk_example_names { "api.example.com" } else { "api.silly.test" },
            },
            silly::HostDeclaration {
                listener_id: 1,
                scope: "api",
                authority: mixed_api_alias(switched_alias, rpk_example_names),
            },
            silly::HostDeclaration {
                listener_id: 1,
                scope: "web",
                authority: if rpk_example_names { "web.example.com" } else { "web.silly.test" },
            },
            silly::HostDeclaration {
                listener_id: 1,
                scope: "api",
                authority: "shared.silly.test",
            },
            silly::HostDeclaration {
                listener_id: 2,
                scope: "web",
                authority: "shared.silly.test",
            },
        ],
    };
}

struct MixedApp {
    config: MixedConfig,
    is_lane: bool,
    owner: i64,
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
        owner: owner.id,
    };
}

fn init_mixed_lane(seed: MixedConfig, owner: silly::Owner) -> MixedApp {
    return MixedApp {
        config: seed,
        is_lane: true,
        owner: owner.id,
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
        api.get("/worker", MixedRoute.ApiWorker);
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
    let hosts = mixed_host_table(app.config.switched_alias, app.config.rpk_example_names);
    router.apply_host_declarations(hosts.rows);
    if app.config.tls_http_default {
        router.bind_default_host(1, "web");
    }
    router.bind_host(3, "admin", "admin.silly.test");
    router.bind_default_host(3, "admin");
}

fn handle_mixed(ctx: silly::Context<MixedApp, silly::NoStream> & , route: MixedRoute) {
    let body = match route {
        ApiHealth => {
            str("api-health|listener=", ctx.request.listener_id, "|scope=", ctx.request.host_selection.scope)
        },
        ApiWorker => {
            str("api-worker|owner=", ctx.app.owner)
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
    leaf1_key: u8[:], fallback: i64, switched_alias: bool, listener_id: i64,
    local_port: i64, registry: silly::HostScopeRegistry) -> silly_tls::Context {
    var credentials: silly_tls::Certificate[>..] = [];
    if listener_id == 1 {
        credentials.push(silly_tls::Certificate {
            chain: leaf0_cert,
            key: leaf0_key,
        });
        credentials.push(silly_tls::Certificate {
            chain: leaf1_cert,
            key: leaf1_key,
        });
    } else {
        credentials.push(silly_tls::Certificate {
            chain: leaf1_cert,
            key: leaf1_key,
        });
    }
    let certs = silly_tls::Certificates {
        credentials: credentials,
        default: fallback,
    };
    let hosts = mixed_host_table(switched_alias, false);
    let context, error = silly_tls_hosts::prepare_host_certificates(certs, hosts.rows,
        MIXED_TLS_IDENTITIES, registry, listener_id, local_port, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn build_dual_sni_context(api_rsa_cert: u8[:], api_rsa_key: u8[:], api_ec_cert: u8[:],
    api_ec_key: u8[:], web_cert: u8[:], web_key: u8[:], fallback: i64,
    switched_alias: bool, registry: silly::HostScopeRegistry, local_port: i64) -> silly_tls::Context {
    let api_alternate: silly_tls::CredentialPair[1] = [silly_tls::CredentialPair {
        chain: api_ec_cert,
        key: api_ec_key,
    }];
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: api_rsa_cert,
            key: api_rsa_key,
            alternate_pairs: api_alternate,
        },
        silly_tls::Certificate {
            chain: web_cert,
            key: web_key,
        },
    ];
    let certs = silly_tls::Certificates {
        credentials: credentials,
        default: fallback,
    };
    let hosts = mixed_host_table(switched_alias, false);
    let context, error = silly_tls_hosts::prepare_host_certificates(certs, hosts.rows,
        MIXED_TLS_IDENTITIES, registry, 1, local_port, silly_tls::Policy {
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn build_rpk_context(raw_key: u8[:], web_cert: u8[:], web_key: u8[:],
    fallback: i64, registry: silly::HostScopeRegistry, local_port: i64) -> silly_tls::Context {
    var credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            format: silly_tls::CredentialFormat.RawPublicKey,
            raw_key: raw_key,
        },
        silly_tls::Certificate { chain: web_cert, key: web_key },
    ];
    let certs = silly_tls::Certificates { credentials: credentials, default: fallback };
    let hosts = mixed_host_table(false, true);
    let context, error = silly_tls_hosts::prepare_host_certificates(certs, hosts.rows,
        MIXED_TLS_IDENTITIES, registry, 1, local_port, silly_tls::Policy {});
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn run_mixed_mode(argv: u8[:][:]) {
    let dual = argv[1] == "dual";
    assert(argv.len == (if dual { 14 } else { 13 }));
    let http_port = parse_i32(argv[2]);
    let https_port = parse_i32(argv[3]);
    let admin_port = parse_i32(argv[4]);
    let default_arg = if dual { 11 } else { 9 };
    let sni_default = parse_default(argv[default_arg]);
    let tls_http_default = parse_i32(argv[default_arg + 1]) != 0;
    let switched_alias = argv[default_arg + 2] == "switched.silly.test";
    let https2_port = if dual { 0 } else { parse_i32(argv[12]) };
    var scope_entries: silly::RouteEntry<MixedRoute>[>..] = [];
    var scope_segments: silly::RouteSegment[>..] = [];
    var scope_bytes: u8[>..] = [];
    var scope_router = silly::Router<MixedRoute> {
        entries: scope_entries,
        segments: scope_segments,
        bytes: scope_bytes,
        ..
    };
    var scope_app = MixedApp {
        config: MixedConfig {
            http_port: http_port,
            https_port: https_port,
            https2_port: https2_port,
            tls_http_default: tls_http_default,
            switched_alias: switched_alias,
            rpk_example_names: false,
        },
        is_lane: false,
        owner: 0,
    };
    define_mixed(scope_router, scope_app);
    let scope_plan = silly::prepare(scope_router);
    assert(scope_plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(scope_plan);
    let context = if dual {
        build_dual_sni_context(argv[5], argv[6], argv[7], argv[8], argv[9], argv[10],
            sni_default, switched_alias, registry, https_port)
    } else {
        build_sni_context(argv[5], argv[6], argv[7], argv[8], sni_default,
            switched_alias, 1, https_port, registry)
    };
    let context2 = if dual {
        build_sni_context(argv[9], argv[10], argv[9], argv[10], -1,
            switched_alias, 2, -1, registry)
    } else {
        build_sni_context(argv[5], argv[6], argv[7], argv[8], -1,
            switched_alias, 2, https2_port, registry)
    };

    var l_http = silly_transport::listen("0.0.0.0", http_port, 128);
    var l_https = silly_transport::listen("127.0.0.1", https_port, 128);
    var l_https2 = silly_transport::listen("127.0.0.1", https2_port, 128);
    var l_admin = silly_transport::listen("127.0.0.1", admin_port, 128);
    var wake = silly_transport::wake_pair();
    assert(l_http.status == silly_transport::IoStatus.Ready);
    assert(l_https.status == silly_transport::IoStatus.Ready);
    assert(l_https2.status == silly_transport::IoStatus.Ready);
    assert(l_admin.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);

    var listeners: silly_transport::Descriptor[4] = [
        l_http.descriptor,
        l_https.descriptor,
        l_https2.descriptor,
        l_admin.descriptor,
    ];
    let options = silly::RuntimeOptions {
        listener_tls_provider: [0, silly_tls::dispatch(), silly_tls::dispatch(), 0],
        listener_tls_context: [0, context.handle, context2.handle, 0],
        workers: 3,
        accept_queue_max: 4,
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
        https2_port: https2_port,
        tls_http_default: tls_http_default,
        switched_alias: switched_alias,
        rpk_example_names: false,
    };
    let result = silly::run_runtime_listeners_with_executor(options, listeners, wake.reader, seed,
        mixed_io_worker, mixed_lane_worker);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    silly_tls::free_context(context2);
    assert(result.ok);
}

fn run_rpk_mode(argv: u8[:][:]) {
    assert(argv.len == 8 || argv.len == 9);
    if silly_tls_rpk_supported() == 0 {
        exit(77);
    }
    let http_port = parse_i32(argv[2]);
    let https_port = parse_i32(argv[3]);
    let admin_port = parse_i32(argv[4]);
    let fallback = if argv.len == 9 { parse_default(argv[8]) } else { -1 };
    var scope_entries: silly::RouteEntry<MixedRoute>[>..] = [];
    var scope_segments: silly::RouteSegment[>..] = [];
    var scope_bytes: u8[>..] = [];
    var scope_router = silly::Router<MixedRoute> {
        entries: scope_entries,
        segments: scope_segments,
        bytes: scope_bytes,
        ..
    };
    var scope_app = MixedApp {
        config: MixedConfig {
            http_port: http_port,
            https_port: https_port,
            https2_port: 0,
            tls_http_default: true,
            switched_alias: false,
            rpk_example_names: true,
        },
        is_lane: false,
        owner: 0,
    };
    define_mixed(scope_router, scope_app);
    let scope_plan = silly::prepare(scope_router);
    assert(scope_plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(scope_plan);
    let context = build_rpk_context(argv[5], argv[6], argv[7], fallback, registry, https_port);
    var l_http = silly_transport::listen("0.0.0.0", http_port, 128);
    var l_https = silly_transport::listen("127.0.0.1", https_port, 128);
    // define_mixed publishes admin routes on listener 3, so keep the runtime
    // listener table aligned even though this fixture does not serve listener 2.
    var l_reserved = silly_transport::listen("127.0.0.1", 0, 128);
    var l_admin = silly_transport::listen("127.0.0.1", admin_port, 128);
    var wake = silly_transport::wake_pair();
    assert(l_http.status == silly_transport::IoStatus.Ready);
    assert(l_https.status == silly_transport::IoStatus.Ready);
    assert(l_reserved.status == silly_transport::IoStatus.Ready);
    assert(l_admin.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    var listeners: silly_transport::Descriptor[4] = [
        l_http.descriptor,
        l_https.descriptor,
        l_reserved.descriptor,
        l_admin.descriptor,
    ];
    let options = silly::RuntimeOptions {
        listener_tls_provider: [0, silly_tls::dispatch(), 0, 0],
        listener_tls_context: [0, context.handle, 0, 0],
        workers: 3,
        accept_queue_max: 4,
        connections_max: 64,
        worker: silly::WorkerOptions {
            limits: silly::Limits { body_bytes_max: 64, output_bytes_max: 256, .. },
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
    let seed = MixedConfig { http_port: http_port, https_port: https_port, https2_port: 0,
        tls_http_default: true, switched_alias: false, rpk_example_names: true };
    let result = silly::run_runtime_listeners_with_executor(options, listeners,
        wake.reader, seed, mixed_io_worker, mixed_lane_worker);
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
    let registry = silly::host_scope_registry(plan);
    let context = build_sni_context(argv[3], argv[4], argv[5], argv[6], 1, false, 1,
        parse_i32(argv[2]), registry);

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
    if argv[1] == "mixed" || argv[1] == "dual" {
        virtual_hosts_fixture::run_mixed_mode(argv);
    } else if argv[1] == "rpk" {
        virtual_hosts_fixture::run_rpk_mode(argv);
    } else if argv[1] == "stream" {
        virtual_hosts_fixture::run_stream_mode(argv);
    } else if argv[1] == "legacy" {
        virtual_hosts_fixture::run_legacy_mode(argv);
    } else {
        assert(false);
    }
}
