namespace proxy_server;

import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../../";

import std;

import.proxy_fixture;
import client.proxy;
import client.response;

struct App {
    client: silly_client::Client,
    upstream: u8[..128] = [],
    refused: u8[..128] = [],
    stall: u8[..128] = [],
    cancellation_cases: i64 = 0,
}
enum Route {
    Proxy,
    Buffered,
    Stats,
}
struct Started {
    ok: bool = true,
}
struct Stopped {
    ok: bool,
}
type Context = silly::Context<App, silly_client::ProxyTransfer>;

fn target(ctx: Context&, options: silly_client::ProxyOptions&) -> u8[>..] {
    let value = ctx.request.target;
    if value == "/reset" || value == "/connect-stall" || value == "/stall-upload"
        || value == "/stall-header" || value == "/stall-body" {
        assert(ctx.app.cancellation_cases < 13);
        options.tag = (3 + ctx.app.cancellation_cases) as u64;
        ctx.app.cancellation_cases += 1;
    }
    var path: u8[>..] = [];
    if starts_with(value, "/coupled/") {
        options.forward_close_connection = true;
        path.append(value[8..]);
        if path == "/close-final-inspect" {
            options.tag = 16;
            path.clear();
            path.append("/close-final");
        } else if path == "/close-injected" {
            options.tag = 17;
            path.clear();
            path.append("/health");
        }
    } else if value == "/timing-off" {
        path.append("/timing");
    } else if starts_with(value, "/incoming/") {
        options.authorization = silly_client::ProxyAuthorization.Incoming;
        options.host = silly_client::ProxyHost.Incoming;
        path.append(value[9..]);
    } else if starts_with(value, "/override/") {
        options.authorization = silly_client::ProxyAuthorization.Override;
        options.authorization_value = "Bearer supplied";
        options.host = silly_client::ProxyHost.Override;
        options.host_value = "custom.upstream";
        path.append(value[9..]);
    } else if starts_with(value, "/auto/") {
        options.decoding = silly_client::ContentDecoding.Automatic;
        path.append(value[5..]);
    } else if value == "/audit" {
        options.inspection_bytes_max = 128;
        options.tag = 1;
        path.append("/audit");
    } else if value == "/inspect-trailers" {
        options.inspection_bytes_max = 128;
        path.append("/trailers");
    } else if value == "/inspect-unannounced-trailers" {
        options.inspection_bytes_max = 128;
        path.append("/unannounced-inspect-trailers");
    } else if value == "/cap" {
        options.inspection_bytes_max = 8;
        path.append("/large");
    } else if value == "/mapped" {
        options.tag = 2;
        return str(ctx.app.refused, "/");
    } else if value == "/connect-stall" {
        return str(ctx.app.stall, "/");
    } else if starts_with(value, "/rewrite/") {
        path.append("/echo/");
        path.append(value[9..]);
    } else if value == "/buffered" {
        path.append("/echo");
    } else {
        path.append(value);
    }
    return str(ctx.app.upstream, path);
}

fn handle(ctx: Context&, route: Route) {
    if route == Route.Stats {
        var stats = str(proxy_fixture::silly_proxy_stat(0, 1), ",", proxy_fixture::silly_proxy_stat(1, 1),
            ",", proxy_fixture::silly_proxy_stat(2, 0));
        for tag in 16 {
            stats.append(str(",", proxy_fixture::silly_proxy_stat(3, tag)));
        }
        assert(silly::respond_text(ctx, 200, stats) == silly::ResponseError.None);
        return;
    }
    const overrides = [silly_client::RequestHeader {
            name: "X-Override",
            value: "configured",
        }];
    var options = silly_client::ProxyOptions {
        client: ctx.app.client,
        headers: overrides,
        pending_bytes_max: 257,
        ..
    };
    let url = target(ctx, options);
    options.target_url = url;
    if starts_with(ctx.request.target, "/hints") {
        options.tag = 15;
    }
    let result = silly_client::proxy_response(ctx, options);
    if result != silly::ResponseError.None {
        silly::fail_response(ctx.response, result);
    }
}

fn map_error(failure: silly_client::ProxyFailure) -> silly_client::ProxyErrorResponse {
    var result = silly_client::ProxyErrorResponse {
    };
    result.status = if failure.tag == 2 {
        599
    } else {
        502
    };
    result.body.append(if failure.tag == 2 {
            "mapped failure"
        } else {
            "upstream failure"
        });
    result.content_type.append("text/plain");
    return result;
}

fn inspect(info: silly_client::ProxyInspection, head: silly_client::ClientResponse&, bytes: u8[:]) -> i32 {
    proxy_fixture::silly_proxy_inspected(info.tag as i64, bytes.len);
    if info.tag == 1 {
        assert(info.buffered);
        assert(bytes == "audited");
        assert(head.status_code == 200);
        return 201;
    }
    if info.tag == 16 {
        head = silly_client::parse_client_response(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", 200);
    } else if info.tag == 17 {
        head = silly_client::parse_client_response(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 7\r\n\r\n", 200);
    }
    assert(!info.buffered || bytes.len <= 32768);
    return 0;
}

fn step(state: silly_client::ProxyTransfer&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    if event == silly::StreamEvent.Cancelled {
        proxy_fixture::silly_proxy_cancelled(state.tag as i64);
    }
    if state.tag == 15 {
        return silly_client::proxy_step(state, event, out);
    }
    return silly_client::proxy_step_with_policy(state, event, out, map_error, inspect);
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

thread_fn server(listener: i32, wake: i32, client: silly_client::Client, log_path: u8[..256], level: u8) {
    var app = App {
        client: client,
        ..
    };
    var config: u8[128] = [0; 128];
    let upstream = proxy_fixture::silly_proxy_config(0, config);
    assert(upstream > 0);
    app.upstream.append(config[..upstream]);
    let refused = proxy_fixture::silly_proxy_config(1, config);
    assert(refused > 0);
    app.refused.append(config[..refused]);
    let stall = proxy_fixture::silly_proxy_config(2, config);
    assert(stall > 0);
    app.stall.append(config[..stall]);
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.rewrite_header(silly::HeaderRewrite.Add, "X-Proxy-Rewrite", "once");
    router.server_timing(silly::ServerTiming.On);
    router.scope("/timing-off") {
        group =>
        group.server_timing(silly::ServerTiming.Off);
        group.get("", Route.Proxy, silly::RouteOptions {
                body: silly::BodyMode.Streamed,
                body_bytes_max: 4 * 1024 * 1024,
                ..
            });
    };
    router.get("/__stats", Route.Stats);
    router.post("/buffered", Route.Buffered);
    router.scope("/hints-configured-gated") {
        hints =>
        hints.rewrite_header(silly::HeaderRewrite.Add, "X-Proxy-Early", "once", silly::HeaderRewritePhase.Early);
        hints.any("", Route.Proxy, silly::RouteOptions {
                body: silly::BodyMode.Streamed,
                body_bytes_max: 4 * 1024 * 1024,
                ..
            });
        const configured = [silly::HeaderView {
                name: "Link",
                value: "</configured>"
            }];
        hints.configure_early_hints(configured);
    };
    router.any("/*path", Route.Proxy, silly::RouteOptions {
            body: silly::BodyMode.Streamed,
            body_bytes_max: 4 * 1024 * 1024,
            ..
        });
    var selector: u8[>..] = [];
    env("SILLY_PROXY_HINT_POLICY", selector);
    let policy = if selector == "all" {
        silly::SendInformational.All
    } else if selector == "none" {
        silly::SendInformational.None
    } else {
        silly::SendInformational.ExceptH1
    };
    var identity_selector: u8[>..] = [];
    env("SILLY_PROXY_IDENTITY_MODE", identity_selector);
    let identity_mode = if identity_selector == "off" {
        silly::ServerNameMode.Off
    } else if identity_selector == "preserve" {
        silly::ServerNameMode.Preserve
    } else {
        silly::ServerNameMode.On
    };
    var missing_date_selector: u8[>..] = [];
    env("SILLY_PROXY_MISSING_DATE", missing_date_selector);
    let identity = silly::ResponseIdentityOptions {
        name: "proxy-test",
        mode: identity_mode,
        emit_missing_proxy_date: missing_date_selector != "off",
    };
    let result = silly::run_prepared_stream_server<Route, App, silly_client::ProxyTransfer>(silly::ServerOptions {
            response_identity: identity,
            log_config: quill::Config {
                level: level,
                format: quill::Format.Json,
                output: quill::Output.File {
                    path: log_path,
                },
                time: quill::Time.Off,
                ..
            },
            send_informational: policy,
            protocols: silly::ListenerProtocols.Http1AndHttp2 {
                limits: silly::Http2Limits {
                    max_streams: 4,
                    ..
                },
                ..
            },
            limits: silly::Limits {
                body_bytes_max: 1024,
                output_bytes_max: 256,
                ..
            },
            connections_max: 4,
            work_bytes_per_turn: 257,
            accepts_per_turn: 4,
            dispatches_per_turn: 4,
            poll_timeout_ms: 10,
            body_limits: silly::BodyLimits {
                bytes_max: 4 * 1024 * 1024,
                ..
            },
            body_read_bytes_max: 257,
            ..
        }, silly_transport::Descriptor {
            fd: listener,
        }, silly_transport::Descriptor {
            fd: wake,
        },
        silly::prepare(router), app, handle, step, lifecycle);
    assert(qput(Stopped {
            ok: result.ok,
        }));
}
