// Verifies E2.S2 scope/route propagation across buffered, policy, and keep-alive paths.
namespace route_host_propagation_test;

import quill from "../../vendors/quill";
import silly from "../../";

import std;

import.body_socket_fixture;

let DEADLINE_MS = 10000;

enum BufRoute {
    RootOnly,
    ApiHealth,
    ApiItem,
    ApiUpload,
    WebHealth,
    WebItem,
    WebUpload,
}

struct BufApp {
    rejected_entered: i64 = 0,
}

type BufContext = silly::Context<BufApp, silly::NoStream>;

struct Stopped {
    ok: bool,
    rejected_entered: i64 = 0,
}

fn define_buffered(router: silly::Router<BufRoute>&, app: BufApp&) {
    router.get("/root-only", BufRoute.RootOnly);
    router.host("api.example.com") {
        api =>
        api.alias("api.example.com");
        api.alias("alias.api.test");
        api.cors(silly::CorsPolicy {
                origin: "https://api.origin.test",
                ..
            });
        api.error_policy(1);
        api.policy = silly::RoutePolicy {
            head_from_get: true,
            automatic_options: true,
            method_not_allowed: true,
        };
        api.get("/health", BufRoute.ApiHealth);
        api.get("/items/:id", BufRoute.ApiItem);
        api.post("/upload", BufRoute.ApiUpload, silly::RouteOptions {
                body_bytes_max: 4,
                ..
            });
    };
    router.host("web.example.com") {
        web =>
        web.alias("web.example.com");
        web.cors(silly::CorsPolicy {
                origin: "https://web.origin.test",
                ..
            });
        web.error_policy(2);
        web.policy = silly::RoutePolicy {
            head_from_get: false,
            automatic_options: false,
            method_not_allowed: true,
        };
        web.get("/health", BufRoute.WebHealth);
        web.get("/items/:id", BufRoute.WebItem);
        web.post("/upload", BufRoute.WebUpload, silly::RouteOptions {
                body_bytes_max: 16,
                ..
            });
    };
}

fn handle_buffered(ctx: BufContext&, route: BufRoute) {
    let status_tag = match ctx.request.host_selection.status {
        MatchedBinding => "matched",
        DefaultScope => "default",
        LegacyScope => "legacy",
        Unmatched => "unmatched",
    };
    let id = ctx.param("id");
    let body = match route {
        RootOnly => {
            ctx.app.rejected_entered += 1;
            str("root")
        },
        ApiHealth => str("host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
            "|status=", status_tag, "|route=", ctx.request.route_id, "|listener=", ctx.request.listener_id),
        ApiItem => str("host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
            "|status=", status_tag, "|route=", ctx.request.route_id, "|id=", id.value),
        ApiUpload => str("host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
            "|route=", ctx.request.route_id, "|upload=api"),
        WebHealth => str("host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
            "|status=", status_tag, "|route=", ctx.request.route_id, "|listener=", ctx.request.listener_id),
        WebItem => str("host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
            "|status=", status_tag, "|route=", ctx.request.route_id, "|id=", id.value),
        WebUpload => str("host=", ctx.request.host, "|scope=", ctx.request.host_selection.scope,
            "|route=", ctx.request.route_id, "|upload=web"),
    };
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, body) == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

fn render_buffered_error(response: silly::Response&, failure: silly::ResponseFailure) {
    assert(silly::begin_response(response, failure.status) == silly::ResponseError.None);
    assert(silly::append_body(response, str("ep=", failure.error_policy)) == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
}

thread_fn serve_buffered(listener: i32, wake: i32) {
    var app = BufApp {
    };
    var entries: silly::RouteEntry<BufRoute>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<BufRoute> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    define_buffered(router, app);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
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
    let result = silly::run_prepared_server_with_cleanup_and_errors(options,
        silly_transport::Descriptor {
            fd: listener
        }, silly_transport::Descriptor {
            fd: wake
        }, plan, app, handle_buffered, silly::endpoint_cleanup, render_buffered_error);
    assert(qput(Stopped {
            ok: result.ok,
            rejected_entered: app.rejected_entered,
        }));
}

fn receive_until(socket: silly_transport::Descriptor, needle: u8[:]) -> u8[>..] {
    var output: u8[>..] = [];
    var bytes: u8[1024] = [0; 1024];
    let deadline = body_socket::now() + DEADLINE_MS;
    while body_socket::now() < deadline {
        let result = silly_transport::read(socket, bytes);
        match result.status {
            Ready => {
                assert(result.count <= 4096 - output.len);
                output.append(bytes[..result.count]);
                if find(output, needle) >= 0 {
                    return output;
                }
            },
            Closed => {
                return output;
            },
            WouldBlock => {
                body_socket::ready(socket, silly_transport::READ, deadline);
            },
            Interrupted => {
            },
            _ => {
                assert(false);
            },
        }
    }
    abort("propagation test needle timed out");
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

fn verify_captures_and_methods(p: i32) {
    let r_api = roundtrip(p, str("GET /items/42 HTTP/1.1\r\nHost: API.EXAMPLE.COM.\r\n",
        "Origin: https://api.origin.test\r\nConnection: close\r\n\r\n"));
    assert(starts_with(r_api, "HTTP/1.1 200 "));
    assert(find(r_api, "Access-Control-Allow-Origin: https://api.origin.test\r\n") >= 0);
    assert(response_body(r_api) == "host=api.example.com|scope=1|status=matched|route=2|id=42");

    let r_alias = roundtrip(p,
        "GET /items/99 HTTP/1.1\r\nHost: alias.api.test\r\nConnection: close\r\n\r\n");
    assert(starts_with(r_alias, "HTTP/1.1 200 "));
    assert(response_body(r_alias) == "host=api.example.com|scope=1|status=matched|route=2|id=99");

    let r_web = roundtrip(p, str("GET /items/7 HTTP/1.1\r\nHost: web.example.com\r\n",
        "Origin: https://web.origin.test\r\nConnection: close\r\n\r\n"));
    assert(starts_with(r_web, "HTTP/1.1 200 "));
    assert(find(r_web, "Access-Control-Allow-Origin: https://web.origin.test\r\n") >= 0);
    assert(response_body(r_web) == "host=web.example.com|scope=2|status=matched|route=5|id=7");

    let r_head_api = roundtrip(p, "HEAD /health HTTP/1.1\r\nHost: alias.api.test\r\nConnection: close\r\n\r\n");
    assert(starts_with(r_head_api, "HTTP/1.1 200 "));
    assert(response_body(r_head_api) == "");

    let r_head_web = roundtrip(p, "HEAD /health HTTP/1.1\r\nHost: web.example.com\r\nConnection: close\r\n\r\n");
    assert(starts_with(r_head_web, "HTTP/1.1 405 "));
    assert(find(r_head_web, "Allow: GET\r\n") >= 0);
    assert(response_body(r_head_web) == "");

    let r_opt_api = roundtrip(p, "OPTIONS /health HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n");
    assert(starts_with(r_opt_api, "HTTP/1.1 204 "));
    assert(find(r_opt_api, "Allow: GET, HEAD, OPTIONS\r\n") >= 0);

    let r_405_api = roundtrip(p, "POST /health HTTP/1.1\r\nHost: alias.api.test\r\nConnection: close\r\n\r\n");
    assert(starts_with(r_405_api, "HTTP/1.1 405 "));
    assert(find(r_405_api, "Allow: GET, HEAD, OPTIONS\r\n") >= 0);
    assert(response_body(r_405_api) == "ep=1");
}

fn verify_isolation_and_keepalive(p: i32) {
    let r_404_api = roundtrip(p, "GET /root-only HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n");
    assert(starts_with(r_404_api, "HTTP/1.1 404 "));
    assert(response_body(r_404_api) == "ep=1");

    let r_404_web = roundtrip(p, "GET /root-only HTTP/1.1\r\nHost: web.example.com\r\nConnection: close\r\n\r\n");
    assert(starts_with(r_404_web, "HTTP/1.1 404 "));
    assert(response_body(r_404_web) == "ep=2");

    let r_421 = roundtrip(p, str("GET /root-only HTTP/1.1\r\nHost: unknown.example.com\r\n",
        "Origin: https://api.origin.test\r\nConnection: close\r\n\r\n"));
    assert(starts_with(r_421, "HTTP/1.1 421 "));
    assert(find(r_421, "Access-Control-Allow-Origin:") < 0);
    assert(response_body(r_421) == "ep=0");

    let r_cap_api = roundtrip(p,
        "POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 6\r\nConnection: close\r\n\r\n123456");
    assert(starts_with(r_cap_api, "HTTP/1.1 413 "));
    assert(response_body(r_cap_api) == "ep=1");

    let r_cap_web = roundtrip(p,
        "POST /upload HTTP/1.1\r\nHost: web.example.com\r\nContent-Length: 6\r\nConnection: close\r\n\r\n123456");
    assert(starts_with(r_cap_web, "HTTP/1.1 200 "));
    assert(response_body(r_cap_web) == "host=web.example.com|scope=2|route=6|upload=web");

    var ka = body_socket::connect(p);
    body_socket::send_bytes(ka, "GET /items/11 HTTP/1.1\r\nHost: api.example.com\r\n\r\n");
    let ka1 = receive_until(ka, "|id=11");
    assert(find(ka1, "host=api.example.com|scope=1|status=matched|route=2|id=11") >= 0);

    body_socket::send_bytes(ka, "GET /items/22 HTTP/1.1\r\nHost: web.example.com\r\n\r\n");
    let ka2 = receive_until(ka, "|id=22");
    assert(find(ka2, "host=web.example.com|scope=2|status=matched|route=5|id=22") >= 0);

    body_socket::send_bytes(ka, "GET /items/33 HTTP/1.1\r\nHost: alias.api.test\r\nConnection: close\r\n\r\n");
    let ka3 = body_socket::receive_closed(ka);
    assert(response_body(ka3) == "host=api.example.com|scope=1|status=matched|route=2|id=33");
    silly_transport::close(ka);
}

fn test_buffered_propagation() {
    qlimit<Stopped>(1);
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let worker = thread_spawn(serve_buffered, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let p = port.count as i32;

    verify_captures_and_methods(p);
    verify_isolation_and_keepalive(p);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    let stopped, present = qget<Stopped>(DEADLINE_MS);
    assert(present);
    assert(stopped.ok);
    assert(stopped.rejected_entered == 0);
    assert(thread_wait(worker));
    silly_transport::close(wake.writer);
}

fn::main() {
    route_host_propagation_test::test_buffered_propagation();
    print("buffered host scope propagation test passed");
}
