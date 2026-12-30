import quill from "../../../vendors/quill";
import silly from "../../../";

import std;

enum AppRoute {
    Ok,
    Auth,
}

struct TestRes {
    status: i32 = 0,
    body: u8[>..] = [],
}

struct TestReqSpec {
    method: const u8[:] = "GET",
    target: const u8[:] = "/",
    peer_ip: const u8[:] = "127.0.0.1",
    xff: const u8[:] = "",
    auth: const u8[:] = "",
}

fn test_endpoint(ctx: silly::Context<i32, i32> & , route: AppRoute) {
    match route {
        Ok => {
            let _ = silly::begin_response(ctx.response, 200);
        },
        Auth => {
            let token = silly::header(ctx.request, "X-Auth");
            if token.present && token.value == "secret" {
                silly::decline(ctx);
                return;
            }
            let _ = silly::begin_response(ctx.response, 401);
        }
    }
}

fn dispatch_req(plan: silly::RoutePlan<AppRoute>&, app: i32&, spec: TestReqSpec) -> TestRes {
    var hdrs: silly::HeaderView[>..] = [];
    if spec.xff.len > 0 {
        hdrs.push(silly::HeaderView {
            name: "X-Forwarded-For",
            value: spec.xff,
        });
    }
    if spec.auth.len > 0 {
        hdrs.push(silly::HeaderView {
            name: "X-Auth",
            value: spec.auth,
        });
    }
    var parsed_ip: u32 = 0;
    let _ = silly::parse_ipv4_u32(spec.peer_ip, parsed_ip);
    let raw_ip: u8[4] = [
        ((parsed_ip >> 24) & 255) as u8,
        ((parsed_ip >> 16) & 255) as u8,
        ((parsed_ip >> 8) & 255) as u8,
        (parsed_ip & 255) as u8,
    ];
    var req = silly::Request {
        actual_peer_addr: silly::PeerAddress {
            family: silly::PeerFamily.Ipv4,
            origin: silly::PeerOrigin.OsPeer,
            port: 12345,
            raw: raw_ip,
            text: spec.peer_ip,
        },
        method: spec.method,
        target: spec.target,
        headers: hdrs,
    };
    var res_headers: silly::HeaderField[>..] = [];
    var res_bytes: u8[>..] = [];
    var res_output: u8[>..] = [];
    var res = silly::Response {
        limits: silly::Limits {
        },
        header_fields: res_headers,
        header_bytes: res_bytes,
        output: res_output,
        ..
    };
    var ctx = silly::Context<i32, i32> {
        request: req,
        response: res,
        app: app,
    };
    silly::dispatch_route(plan, ctx, test_endpoint);
    return TestRes {
        status: res.status,
        body: copy(res.output),
    };
}

fn p_addr(cidrs: const(const u8[:])[:],
    src: silly::AclAddrSource = silly::AclAddrSource.Forwarded) -> silly::AclPredicateSpec {
        return silly::AclPredicateSpec {
            kind: silly::AclPredicateKind.Addr,
            addr_source: src,
            cidrs: cidrs,
        };
    }

fn p_prefix(val: const u8[:]) -> silly::AclPredicateSpec {
    return silly::AclPredicateSpec {
        kind: silly::AclPredicateKind.Path,
        match_mode: silly::AclStringMatch.Prefix,
        value: val,
    };
}

fn p_exact(val: const u8[:]) -> silly::AclPredicateSpec {
    return silly::AclPredicateSpec {
        kind: silly::AclPredicateKind.Path,
        match_mode: silly::AclStringMatch.Exact,
        value: val,
    };
}

fn admin_group(r: silly::Router<AppRoute>&) {
    silly::acl_deny(r, [p_addr(["10.0.0.99/32"], silly::AclAddrSource.Direct)], 403);
    silly::get(r, "/panel", AppRoute.Ok);
}

fn other_group(r: silly::Router<AppRoute>&) {
    silly::get(r, "/info", AppRoute.Ok);
}

fn cleared_group(r: silly::Router<AppRoute>&) {
    silly::acl_clear_trusted_proxies(r);
    silly::get(r, "/b", AppRoute.Ok);
}

fn test_scope_layering_and_isolation() {
    var router_entries: silly::RouteEntry<AppRoute>[>..] = [];
    var router_segments: silly::RouteSegment[>..] = [];
    var router_bytes: u8[>..] = [];
    var router = silly::Router<AppRoute> {
        entries: router_entries,
        segments: router_segments,
        bytes: router_bytes,
        ..
    };
    silly::acl_allow(router, [p_addr(["10.0.0.0/8"], silly::AclAddrSource.Direct)]);
    silly::acl_deny(router, [p_prefix("/secret")], 403);
    silly::get(router, "/public", AppRoute.Ok);
    silly::scope(router, "/admin") {
        r =>
            silly::acl_deny(r, [p_addr(["10.0.0.99/32"], silly::AclAddrSource.Direct)], 403);
        silly::get(r, "/panel", AppRoute.Ok);
    }
    silly::scope(router, "/other") {
        r =>
            silly::get(r, "/info", AppRoute.Ok);
    }
    let plan = silly::prepare(router);
    assert(silly::plan_acl_enabled(plan));
    var app: i32 = 0;
    let ip_ok = "10.0.0.1";
    let ip_blocked_admin = "10.0.0.99";
    let r1 = dispatch_req(plan, app, TestReqSpec {
        target: "/public",
        peer_ip: ip_ok,
    });
    assert(r1.status == 200);
    let r2 = dispatch_req(plan, app, TestReqSpec {
        target: "/admin/panel",
        peer_ip: ip_blocked_admin,
    });
    assert(r2.status == 403);
    let r3 = dispatch_req(plan, app, TestReqSpec {
        target: "/other/info",
        peer_ip: ip_blocked_admin,
    });
    assert(r3.status == 200);
}

fn test_trusted_proxies_override_and_clear() {
    var router_entries: silly::RouteEntry<AppRoute>[>..] = [];
    var router_segments: silly::RouteSegment[>..] = [];
    var router_bytes: u8[>..] = [];
    var router = silly::Router<AppRoute> {
        entries: router_entries,
        segments: router_segments,
        bytes: router_bytes,
        ..
    };
    silly::acl_trusted_proxies(router, ["127.0.0.1/32"]);
    silly::acl_deny(router, [p_addr(["203.0.113.5/32"])], 403);
    silly::get(router, "/a", AppRoute.Ok);
    silly::scope(router, "/cleared") {
        r =>
            silly::acl_clear_trusted_proxies(r);
        silly::get(r, "/b", AppRoute.Ok);
    }
    let plan = silly::prepare(router);
    var app: i32 = 0;
    let loopback = "127.0.0.1";
    let r1 = dispatch_req(plan, app, TestReqSpec {
        target: "/a",
        peer_ip: loopback,
        xff: "203.0.113.5",
    });
    assert(r1.status == 403);
    let r2 = dispatch_req(plan, app, TestReqSpec {
        target: "/cleared/b",
        peer_ip: loopback,
        xff: "203.0.113.5",
    });
    assert(r2.status == 200);
}

fn test_acl_use_and_redirect_respond() {
    var router_entries: silly::RouteEntry<AppRoute>[>..] = [];
    var router_segments: silly::RouteSegment[>..] = [];
    var router_bytes: u8[>..] = [];
    var router = silly::Router<AppRoute> {
        entries: router_entries,
        segments: router_segments,
        bytes: router_bytes,
        ..
    };
    silly::acl_use(router, [p_prefix("/api")], AppRoute.Auth);
    silly::acl_redirect(router, [p_exact("/old")], "/new", 301);
    silly::acl_respond(router, [p_exact("/teapot")], 418, "teapot");
    silly::get(router, "/api/data", AppRoute.Ok);
    silly::get(router, "/old", AppRoute.Ok);
    silly::get(router, "/teapot", AppRoute.Ok);
    let plan = silly::prepare(router);
    var app: i32 = 0;
    let ip = "127.0.0.1";
    let r1 = dispatch_req(plan, app, TestReqSpec {
        target: "/api/data",
        peer_ip: ip,
        auth: "bad",
    });
    assert(r1.status == 401);
    let r2 = dispatch_req(plan, app, TestReqSpec {
        target: "/api/data",
        peer_ip: ip,
        auth: "secret",
    });
    assert(r2.status == 200);
    let r3 = dispatch_req(plan, app, TestReqSpec {
        target: "/old",
        peer_ip: ip,
    });
    assert(r3.status == 301);
    let r4 = dispatch_req(plan, app, TestReqSpec {
        target: "/teapot",
        peer_ip: ip,
    });
    assert(r4.status == 418);
    assert(r4.body == "teapot");
}

fn test_zero_acl_fast_path() {
    var router_entries: silly::RouteEntry<AppRoute>[>..] = [];
    var router_segments: silly::RouteSegment[>..] = [];
    var router_bytes: u8[>..] = [];
    var router = silly::Router<AppRoute> {
        entries: router_entries,
        segments: router_segments,
        bytes: router_bytes,
        ..
    };
    silly::get(router, "/fast", AppRoute.Ok);
    let plan = silly::prepare(router);
    assert(!silly::plan_acl_enabled(plan));
    var app: i32 = 0;
    let r = dispatch_req(plan, app, TestReqSpec {
        target: "/fast",
        peer_ip: "127.0.0.1",
    });
    assert(r.status == 200);
}

fn test_acl_error_doc_skip() {
    var router_entries: silly::RouteEntry<AppRoute>[>..] = [];
    var router_segments: silly::RouteSegment[>..] = [];
    var router_bytes: u8[>..] = [];
    var router = silly::Router<AppRoute> {
        entries: router_entries,
        segments: router_segments,
        bytes: router_bytes,
        ..
    };
    silly::acl_deny(router, [p_addr(["10.0.0.99/32"], silly::AclAddrSource.Direct)], 403);
    silly::get(router, "/err403", AppRoute.Ok);
    let plan = silly::prepare(router);
    var app: i32 = 0;
    let r_deny = dispatch_req(plan, app, TestReqSpec {
        target: "/err403",
        peer_ip: "10.0.0.99",
    });
    assert(r_deny.status == 403);

    var hdrs: silly::HeaderView[>..] = [];
    var req = silly::Request {
        actual_peer_addr: silly::PeerAddress {
            family: silly::PeerFamily.Ipv4,
            origin: silly::PeerOrigin.OsPeer,
            port: 12345,
            text: "10.0.0.99",
        },
        method: "GET",
        target: "/err403",
        headers: hdrs,
    };
    var res_headers: silly::HeaderField[>..] = [];
    var res_bytes: u8[>..] = [];
    var res_output: u8[>..] = [];
    var res = silly::Response {
        limits: silly::Limits {
        },
        header_fields: res_headers,
        header_bytes: res_bytes,
        output: res_output,
        ..
    };
    var info_state = silly::InformationalOutput {
    };
    var offer = silly::InformationalOffer {
        state: info_state,
        bytes: silly::EMPTY_INFORMATIONAL_STORAGE,
        skip_acl: true,
    };
    var ctx = silly::Context<i32, i32> {
        request: req,
        response: res,
        app: app,
        informational_output: offer,
    };
    silly::dispatch_route(plan, ctx, test_endpoint);
    assert(res.status == 200);
}

fn test_acl_redirect_routes() {
    var router_entries: silly::RouteEntry<AppRoute>[>..] = [];
    var router_segments: silly::RouteSegment[>..] = [];
    var router_bytes: u8[>..] = [];
    var router = silly::Router<AppRoute> {
        entries: router_entries,
        segments: router_segments,
        bytes: router_bytes,
        ..
    };
    silly::acl_deny(router, [p_addr(["10.0.0.99/32"], silly::AclAddrSource.Direct)], 403);
    silly::redirect(router, "/ext", "https://example.com/dest", silly::RedirectOptions {
        status: 302,
    });
    silly::redirect(router, "/int", "/err403", silly::RedirectOptions {
        status: 307,
    });
    let plan = silly::prepare(router);
    var app: i32 = 0;
    let r_ext = dispatch_req(plan, app, TestReqSpec {
        target: "/ext",
        peer_ip: "10.0.0.1",
    });
    assert(r_ext.status == 302);
    let r_ext_deny = dispatch_req(plan, app, TestReqSpec {
        target: "/ext",
        peer_ip: "10.0.0.99",
    });
    assert(r_ext_deny.status == 403);
    let r_int = dispatch_req(plan, app, TestReqSpec {
        target: "/int",
        peer_ip: "10.0.0.1",
    });
    assert(r_int.status == 307);
}

fn main() {
    test_scope_layering_and_isolation();
    test_trusted_proxies_override_and_clear();
    test_acl_use_and_redirect_respond();
    test_zero_acl_fast_path();
    test_acl_error_doc_skip();
    test_acl_redirect_routes();
}
