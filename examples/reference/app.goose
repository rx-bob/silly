namespace basic_app;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import std;

import.http2_run;
import.http2_scenarios;
import tls.hosts.tls_hosts;
import tls.tls;

type Context = silly::Context<silly::NoState, silly::NoStream>;

struct StreamState {
    payload: u8[..128] = [],
    sent: bool = false,
    echo: bool = false,
    deferred: bool = false,
    hint_gate: bool = false,
    hint_sent: bool = false,
    metadata_sent: bool = false,
    trailers: bool = false,
    status: i32 = 200,
}

enum Route {
    Health,
    CreateWorkspace,
    Service,
    Stream,
    Trailers,
    EmptyTrailers,
    StreamTrailers,
}

struct WorkspaceInput {
    name: const u8[:],
}

struct WorkspaceReply {
    name: const u8[:],
}

fn routes(router: silly::Router<Route>&) {
    router.get("/healthz", Route.Health);
    router.scope("/api/workspaces") {
        group =>
        group.policy = silly::RoutePolicy {
            head_from_get: true,
            automatic_options: true,
            method_not_allowed: true,
        };
        group.post("", Route.CreateWorkspace);
    };
}

fn handle(ctx: Context&, route: Route) {
    match route {
        Health => {
            ctx.respond_text(200, "ok");
        },
        CreateWorkspace => {
            var scratch: u8[>..] = [];
            let input = silly::require_json<WorkspaceInput>(ctx, scratch);
            let reply = WorkspaceReply {
                name: input.name,
            };
            ctx.json(201, reply);
        },
        Service => {
            ctx.respond_text(200, "authenticated-service");
        },
        Stream => {
            ctx.respond_text(404, "not found");
        },
        Trailers => {
            ctx.text(200, "ok");
            ctx.trailer("X-Job-Result", "ready");
        },
        EmptyTrailers => {
            ctx.empty(200);
            ctx.trailer("X-Job-Result", "ready");
        },
        StreamTrailers => {
            ctx.empty(404);
        },
    }
}

fn tls_routes(router: silly::Router<Route>&) {
    router.host("web") {
        web =>
        web.alias("web.service.silly.test");
        web.get("/healthz", Route.Health);
        web.get("/stream/:id", Route.Stream);
    };
    router.host("service") {
        service =>
        service.alias("api.service.silly.test");
        service.get("/api/workspaces", Route.Service);
    };
}

fn parse_port(value: const u8[:]) -> i32 {
    assert(value.len <= 5);
    var port: i32 = 0;
    for digit in value {
        assert(digit >= '0');
        assert(digit <= '9');
        port = port * 10 + (digit - '0');
    }
    assert(port > 0);
    assert(port <= 65535);
    return port;
}

fn handle_tls(ctx: silly::Context<silly::NoState, StreamState> & , route: Route) {
    match route {
        Health => {
            ctx.respond_text(200, "ok");
        },
        CreateWorkspace => {
            ctx.respond_text(404, "not found");
        },
        Service => {
            ctx.respond_text(200, "authenticated-service");
        },
        Trailers => {
            ctx.text(200, "ok");
            ctx.trailer("X-Job-Result", "ready");
        },
        EmptyTrailers => {
            ctx.empty(200);
            ctx.trailer("X-Job-Result", "ready");
        },
        StreamTrailers => {
            assert(ctx.stream(200, StreamState {
                    payload: "ok",
                    trailers: true,
                    ..
                }) == silly::ResponseError.None);
            ctx.declare_trailer("X-Job-Result");
        },
        Stream => {
            let id = ctx.param("id");
            let prefix = "web-stream|id=";
            if id.value.len > 128 - prefix.len {
                ctx.respond_text(400, "stream id too long");
                return;
            }
            var state = StreamState {
            };
            state.payload.append(prefix);
            state.payload.append(id.value);
            assert(ctx.stream(200, state, silly::StreamOptions {
                    content_type: "text/plain",
                    pending_bytes_max: 128,
                    ..
                }) == silly::ResponseError.None);
        },
    }
}

fn lifecycle_tls(app: silly::NoState&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn step_tls(state: StreamState&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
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
        if state.trailers && !silly::add_trailer(out, "X-Job-Result", "ready") {
            return silly::StreamStep.Failed {
                reason: silly::StreamError.InvalidStep
            };
        }
        return silly::StreamStep.Done;
    }
    return silly::StreamStep.Wait {
        wake: silly::Wake.After {
            delay_ms: 1,
        },
    };
}

fn tls_context(plan: silly::RoutePlan<Route>, argv: u8[:][:]) -> silly_tls::Context {
    let credentials: silly_tls::Certificate[2] = [
        silly_tls::Certificate {
            chain: argv[5],
            key: argv[6],
        },
        silly_tls::Certificate {
            chain: argv[3],
            key: argv[4],
        },
    ];
    let certificates = silly_tls::Certificates {
        credentials: credentials,
        default: 1,
    };
    let identities: silly_tls::HostIdentity[2] = [
        silly_tls::HostIdentity {
            listener_id: 0,
            scope: "web",
            certificate: 1,
            client_auth: silly_tls::ClientAuth.Disabled,
        },
        silly_tls::HostIdentity {
            listener_id: 0,
            scope: "service",
            certificate: 0,
            client_auth: silly_tls::ClientAuth.Require {
                ca_file: argv[7],
            },
        },
    ];
    let declarations: silly::HostDeclaration[2] = [
        silly::HostDeclaration {
            listener_id: 0,
            scope: "web",
            authority: "web.service.silly.test",
        },
        silly::HostDeclaration {
            listener_id: 0,
            scope: "service",
            authority: "api.service.silly.test",
        },
    ];
    let context, error = silly_tls_hosts::prepare_host_certificates(silly_tls_hosts::HostCertificateOptions {
            certificates: certificates,
            declarations: declarations,
            identities: identities,
            registry: silly::host_scope_registry(plan),
            listener_id: 0,
            local_port: basic_app::parse_port(argv[2]),
            policy: silly_tls::Policy {
            },
        });
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    return context;
}

fn run_tls_plan(plan: silly::RoutePlan<Route>, app: silly::NoState&, argv: u8[:][:]) {
    let port = basic_app::parse_port(argv[2]);
    let context = basic_app::tls_context(plan, argv);
    var listener = silly_transport::listen("127.0.0.1", port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    let http2 = argv[1] == "tls-h2";
    let options = silly::ServerOptions {
        protocols: if http2 {
            silly::ListenerProtocols.Http1AndHttp2 {
                tls_provider: silly_tls::dispatch_http2()
            }
        } else {
            silly::ListenerProtocols.Http1
        },
        tls_provider: if http2 {
            0
        } else {
            silly_tls::dispatch()
        },
        tls_context: context.handle,
        port: port,
        handshakes_max: 4,
        handshake_timeout_ms: 1500,
        ..
    };
    let result = silly::run_prepared_stream_server<Route, silly::NoState, StreamState>(options,
        listener.descriptor, wake.reader, plan, app, basic_app::handle_tls, basic_app::step_tls,
        basic_app::lifecycle_tls);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    if !result.ok {
        exit(1);
    }
}

fn run_tls(argv: u8[:][:]) {
    assert(argv.len == 8);
    var app = silly::NoState {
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
    basic_app::tls_routes(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    basic_app::run_tls_plan(plan, app, argv);
}

fn::main() {
    let argv = args();
    if argv.len > 1 {
        if argv[1] == "http2-runtime-shared" {
            basic_app::run_http2_shared(argv);
            return;
        }
        if argv[1] == "http2" || argv[1] == "http2-runtime" || argv[1] == "http2-stream"
            || argv[1] == "http2-runtime-executor" || argv[1] == "http2-test-h1" {
            basic_app::run_http2(argv);
            return;
        }
        assert(argv[1] == "tls" || argv[1] == "tls-h2");
        basic_app::run_tls(argv);
        return;
    }
    let options = silly::ServerOptions {
        address: "127.0.0.1",
        port: 8081,
        limits: silly::Limits {
            body_bytes_max: 8 * 1024 * 1024,
            ..
        },
        ..
    };
    let result = silly::serve<basic_app::Route>(options, basic_app::routes, basic_app::handle);
    if !result.ok {
        exit(1);
    }
}
