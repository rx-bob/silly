namespace router_upstream_headers_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

struct CaptureApp {
    last_count: i64 = -1,
    last_op: silly::HeaderRewrite = silly::HeaderRewrite.Add,
}

fn handle(ctx: silly::Context<CaptureApp, silly::NoStream> & , action: i64) {
    ctx.app.last_count = ctx.upstream_headers.commands.len;
    if ctx.upstream_headers.commands.len > 0 {
        ctx.app.last_op = ctx.upstream_headers.commands[0].operation;
    }
    assert(silly::respond_text(ctx, 200, "ok") == silly::ResponseError.None);
}

fn dispatch_case(plan: silly::RoutePlan<i64>&, target: u8[:]) -> CaptureApp {
    var app = CaptureApp {
    };
    var req = silly::Request {
        method: "GET",
        target: target,
        ..
    };
    var out_fields: silly::HeaderField[>..] = [];
    var out_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var resp = silly::Response {
        header_fields: out_fields,
        header_bytes: out_bytes,
        output: output,
        ..
    };
    var ctx = silly::Context<CaptureApp, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
        ..
    };
    silly::dispatch_route(plan, ctx, handle);
    return app;
}

fn test_builder() {
    var rules = silly::UpstreamHeaderRules {
    };
    rules.set("X-Edge", "fra-01");
    rules.add("X-Hop", "silly");
    rules.append("Via", "1.1 edge");
    rules.merge("Vary", "Accept");
    rules.set_if_empty("X-Trace", "abc");
    rules.unset("X-Debug");
    rules.unset_unless(["X-Edge", "Cookie"]);
    rules.unset_cookies(["session", "Host"]);
    rules.unset_cookies_unless(["locale"]);
    assert(rules.error == silly::ResponseError.None);
    let prog = rules.program();
    assert(prog.commands.len == 9);

    var bad = silly::UpstreamHeaderRules {
    };
    bad.set("Host", "evil.example");
    assert(bad.error == silly::ResponseError.InvalidHeader);
    assert(bad.program().commands.len == 0);

    var bad_auth = silly::UpstreamHeaderRules {
    };
    bad_auth.unset("Authorization");
    assert(bad_auth.error == silly::ResponseError.InvalidHeader);

    var bad_h2 = silly::UpstreamHeaderRules {
    };
    bad_h2.unset_unless(["HTTP2-Settings"]);
    assert(bad_h2.error == silly::ResponseError.InvalidHeader);

    var server_ok = silly::UpstreamHeaderRules {
    };
    server_ok.set("Server", "custom");
    assert(server_ok.error == silly::ResponseError.None);
}

fn test_router_scopes() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.proxy_rewrite_header(silly::HeaderRewrite.Set, "X-Global", "1");
    router.get("/plain", 1);

    router.scope("/api") {
        router.proxy_remove_header("X-Debug");
        router.proxy_remove_cookies(["session_id"]);
        router.get("/v1", 2);
    }

    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let plain_app = dispatch_case(plan, "/plain");
    assert(plain_app.last_count == 1);
    assert(plain_app.last_op == silly::HeaderRewrite.Set);

    let api_app = dispatch_case(plan, "/api/v1");
    assert(api_app.last_count == 3);
    assert(api_app.last_op == silly::HeaderRewrite.Set);

    // Rule-free router has zero upstream_headers commands on matched routes.
    var empty_entries: silly::RouteEntry<i64>[>..] = [];
    var empty_segments: silly::RouteSegment[>..] = [];
    var empty_bytes: u8[>..] = [];
    var empty_router = silly::Router<i64> {
        entries: empty_entries,
        segments: empty_segments,
        bytes: empty_bytes,
        ..
    };
    empty_router.get("/static", 3);
    var empty_plan = silly::prepare(empty_router);
    assert(empty_plan.issue.error == silly::RouteError.None);
    let empty_app = dispatch_case(empty_plan, "/static");
    assert(empty_app.last_count == 0);
}

fn::main() {
    router_upstream_headers_test::test_builder();
    router_upstream_headers_test::test_router_scopes();
    print("router upstream headers tests passed");
}
