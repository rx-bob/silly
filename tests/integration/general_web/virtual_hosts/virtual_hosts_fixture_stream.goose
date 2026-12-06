namespace virtual_hosts_fixture;

import silly from "../../../..";

import std;

import.virtual_hosts_fixture_types;
import tls.hosts.tls_hosts;
import tls.tls;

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
    let context = build_sni_context(SniContextOptions {
            leaf0_cert: argv[3],
            leaf0_key: argv[4],
            leaf1_cert: argv[5],
            leaf1_key: argv[6],
            fallback: 1,
            switched_alias: false,
            listener_id: 1,
            local_port: parse_i32(argv[2]),
            registry: registry,
        });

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
