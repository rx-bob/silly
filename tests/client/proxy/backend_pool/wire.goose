namespace pool_wire;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import os;
import std;

import.caps;
import.setup;
import client.backend_pool;
import client.proxy;
import client.proxy_step;
import client.transport;

enum Route {
    Warm,
    Cold,
    Least,
    Fallback,
    One,
    Two,
    Same,
    Secure,
    Untrusted,
    Direct,
    DirectLifetime,
    DirectAuthorization,
    DirectZero,
    Lifetime,
    DecodedLifetime,
    LongLifetime,
    ZeroLifetime,
    InvalidLifetime,
    Pressure,
    Metrics,
    Missing,
    Conflict,
    Invalid,
    StaleHandle,
    UnknownHandle,
}

struct Started {
}
struct Stopped {
    ok: bool
}
type Context = silly::Context<App, silly_client::ProxyTransfer>;

fn pressure_index(target: u8[:]) -> i64 {
    var index: i64 = 0;
    for byte in target[10..] {
        if byte == '/' {
            return index;
        }
        assert(byte >= '0');
        assert(byte <= '9');
        index = index * 10 + byte - '0';
    }
    abort("pressure target is missing its suffix");
    return 0;
}

extern fn silly_client_pool_test_metrics(epoch: i64, fields: i64[:]) -> i64;

fn metrics(ctx: Context&) {
    var fields: i64[18] = [0; 18];
    let result = silly_client_pool_test_metrics(ctx.app.client.epoch, fields);
    if result < 0 {
        assert(silly::respond_text(ctx, 200, "disabled") == silly::ResponseError.None);
        return;
    }
    var output = str(fields[0]);
    for index in 1..fields.len {
        format(output, ",", fields[index]);
    }
    assert(silly::respond_text(ctx, 200, output) == silly::ResponseError.None);
}

fn invalid_destination(ctx: Context&, route: Route) {
    let target = str(ctx.app.direct, "/invalid-check");
    var key = silly_client::BackendPool {
    };
    var options = silly_client::ProxyOptions {
        client: ctx.app.client
    };
    match route {
        Conflict => {
            options.target_url = target;
            options.pool .= ctx.app.pools[0];
        },
        Invalid => {
            options.pool .= key;
        },
        StaleHandle => {
            key.epoch = ctx.app.client.epoch - 1;
            key.id = 1;
            options.pool .= key;
        },
        UnknownHandle => {
            key.epoch = ctx.app.client.epoch;
            key.id = 65;
            options.pool .= key;
        },
        _ => {
        },
    }
    assert(silly_client::proxy_response(ctx, options) == silly::ResponseError.None);
}

fn test_budget(route: Route) -> i64 {
    return match route {
        Lifetime => 100,
        DirectLifetime => 100,
        DirectAuthorization => 100,
        DecodedLifetime => 100,
        LongLifetime => 5000,
        ZeroLifetime => 0,
        DirectZero => 0,
        _ => 2000,
    };
}

fn direct_proxy(ctx: Context&, route: Route) {
    let target = if route == Route.DirectAuthorization {
        str("http://fixture:fixture@", ctx.app.direct[7..], ctx.request.target)
    } else {
        str(ctx.app.direct, ctx.request.target)
    };
    var options = silly_client::ProxyOptions {
        client: ctx.app.client,
        target_url: target,
        keepalive_timeout_ms: test_budget(route),
    };
    if route == Route.InvalidLifetime {
        options.keepalive_timeout_ms = if ctx.request.target == "/invalid-negative" {
            -1
        } else {
            2147483648
        };
        assert(silly_client::proxy_response(ctx, options) == silly::ResponseError.InvalidLimits);
        assert(silly::respond_text(ctx, 200, "invalid limits") == silly::ResponseError.None);
        return;
    }
    assert(silly_client::proxy_response(ctx, options) == silly::ResponseError.None);
}

fn pool_index(route: Route) -> i64 {
    return match route {
        Warm => 0,
        Cold => 1,
        Least => 2,
        Fallback => 3,
        One => 4,
        Lifetime => 4,
        DecodedLifetime => 4,
        LongLifetime => 4,
        ZeroLifetime => 4,
        Two => 5,
        Same => 6,
        Secure => 7,
        Untrusted => 8,
        _ => 0,
    };
}

fn handle(ctx: Context&, route: Route) {
    if route == Route.Missing || route == Route.Conflict || route == Route.Invalid
        || route == Route.StaleHandle || route == Route.UnknownHandle {
        invalid_destination(ctx, route);
        return;
    }
    if route == Route.Metrics {
        metrics(ctx);
        return;
    }
    if route == Route.Direct || route == Route.DirectLifetime || route == Route.DirectAuthorization
        || route == Route.DirectZero
        || route == Route.InvalidLifetime {
        direct_proxy(ctx, route);
        return;
    }
    var options = silly_client::ProxyOptions {
        client: ctx.app.client,
        pending_bytes_max: 1024,
        keepalive_timeout_ms: test_budget(route),
    };
    if route == Route.DecodedLifetime {
        options.decoding = silly_client::ContentDecoding.Automatic;
    }
    if route == Route.Pressure {
        options.pool .= ctx.app.pressure[pressure_index(ctx.request.target)];
    } else {
        options.pool .= ctx.app.pools[pool_index(route)];
    }
    assert(silly_client::proxy_response(ctx, options) == silly::ResponseError.None);
}

fn lifecycle(app: App&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    match event {
        Start _ => {
            assert(qput(Started {
                }));
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

thread_fn server(listener: i32, wake: i32, app: App) {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    let streamed = silly::RouteOptions {
        body: silly::BodyMode.Streamed,
        body_bytes_max: 256 * 1024,
        ..
    };
    router.prefix("/warm", [Route.Warm], streamed);
    router.prefix("/alias", [Route.Warm], streamed);
    router.prefix("/cold", [Route.Cold], streamed);
    router.prefix("/least", [Route.Least], streamed);
    router.prefix("/fallback", [Route.Fallback], streamed);
    router.prefix("/one", [Route.One], streamed);
    router.prefix("/two", [Route.Two], streamed);
    router.prefix("/same", [Route.Same], streamed);
    router.prefix("/secure", [Route.Secure], streamed);
    router.prefix("/untrusted", [Route.Untrusted], streamed);
    router.get("/direct", Route.Direct);
    router.prefix("/direct-ttl", [Route.DirectLifetime], streamed);
    router.prefix("/direct-auth", [Route.DirectAuthorization], streamed);
    router.prefix("/direct-zero", [Route.DirectZero], streamed);
    router.prefix("/ttl", [Route.Lifetime], streamed);
    router.prefix("/ttl-decoded", [Route.DecodedLifetime], streamed);
    router.prefix("/ttl-long", [Route.LongLifetime], streamed);
    router.prefix("/ttl-zero", [Route.ZeroLifetime], streamed);
    router.get("/invalid-negative", Route.InvalidLifetime);
    router.get("/invalid-large", Route.InvalidLifetime);
    router.get("/metrics", Route.Metrics);
    router.get("/missing", Route.Missing);
    router.get("/conflict", Route.Conflict);
    router.get("/invalid", Route.Invalid);
    router.get("/stale-handle", Route.StaleHandle);
    router.get("/unknown-handle", Route.UnknownHandle);
    for index in app.pressure.len {
        router.prefix(str("/pressure/", index), [Route.Pressure], streamed);
    }
    let result = silly::run_prepared_stream_server<Route, App, silly_client::ProxyTransfer>(silly::ServerOptions {
            log_config: quill::Config {
                level: quill::ERROR,
                ..
            },
            connections_max: 8,
            accepts_per_turn: 8,
            poll_timeout_ms: 10,
            body_limits: silly::BodyLimits {
                bytes_max: 256 * 1024,
                ..
            },
            ..
        }, silly_transport::Descriptor {
            fd: listener
        }, silly_transport::Descriptor {
            fd: wake
        },
        silly::prepare(router), app, handle, silly_client::proxy_step, lifecycle);
    assert(qput(Stopped {
            ok: result.ok
        }));
}

fn run() {
    check_epoch_caps();
    let ca = setting("POOL_CA");
    let started_client = silly_client::start_client(silly_client::ClientOptions {
            concurrency_max: 8,
            ca_file: ca,
            ..
        });
    assert(started_client.ok);
    var client = started_client.client;
    let app = setup(client);
    var listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    qlimit<Started>(1);
    qlimit<Stopped>(1);
    let owner = thread_spawn(server, listener.descriptor.fd, wake.reader.fd, app);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let _, ready = qget<Started>(10000);
    assert(ready);
    assert(write_file(setting("POOL_READY"), str(port)));
    let stop = setting("POOL_STOP");
    while !file_exists(stop) {
        sleep_ms(10);
    }
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    let stopped, done = qget<Stopped>(10000);
    assert(done);
    assert(stopped.ok);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
    stop_and_finish(client);
}

fn::main() {
    pool_wire::run();
}
