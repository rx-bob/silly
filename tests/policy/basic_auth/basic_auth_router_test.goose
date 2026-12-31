namespace basic_auth_router_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

struct Route {
    tag: i32 = 0,
}

struct App {
    handled: i32 = 0,
    last_user: u8[..128] = [],
    last_type: u8[..16] = [],
}

fn handle(ctx: silly::Context<App, silly::NoStream> & , route: Route) {
    ctx.app.handled += 1;
    let ru = silly::remote_user(ctx);
    ctx.app.last_user.clear();
    for b in ru.value {
        ctx.app.last_user.push(b);
    }
    let at = silly::auth_type(ctx);
    ctx.app.last_type.clear();
    for b in at.value {
        ctx.app.last_type.push(b);
    }
    ctx.response.status = 200;
}

fn cleanup(app: App&, outcome: silly::HandlerOutcome) {
}

fn dispatch_req(
    plan: silly::RoutePlan<Route>&,
    host: const u8[:],
    target: const u8[:],
    auth_header: const u8[:],
    out_app: App&
) -> i32 {
    var headers: silly::HeaderView[..] = [..8];
    headers.push(silly::HeaderView {
        name: "Host",
        value: host,
    });
    if auth_header.len > 0 {
        headers.push(silly::HeaderView {
            name: "Authorization",
            value: auth_header,
        });
    }
    var req = silly::Request {
        method: "GET",
        target: target,
        headers: headers,
    };
    var hf: silly::HeaderField[>..] = [];
    var hb: u8[>..] = [];
    var out: u8[>..] = [];
    var res = silly::Response {
        limits: silly::Limits {
        },
        header_fields: hf,
        header_bytes: hb,
        output: out,
        ..
    };
    var app_val = App {
    };
    var ctx = silly::Context<App, silly::NoStream> {
        request: req,
        response: res,
        app: app_val,
        ..
    };
    silly::dispatch_route_with_cleanup(plan, ctx, handle, cleanup);
    out_app = ctx.app;
    return ctx.response.status;
}

fn has_header(res: silly::Response&, name: const u8[:]) -> bool {
    for h in res.header_fields {
        let hname = res.header_bytes[h.name_start..h.name_start + h.name_bytes];
        if silly::header_name_equal(hname, name) {
            return true;
        }
    }
    return false;
}

fn setup_admin_scope(r: silly::Router<Route>&) {
    let ht_path = "bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    silly::basic_auth(r, "AdminRealm", ht_path);
    silly::get(r, "/panel", Route {
        tag: 2,
    });
}

fn setup_public_scope(r: silly::Router<Route>&) {
    silly::basic_auth_off(r);
    silly::get(r, "/open", Route {
        tag: 3,
    });
}

fn test_inheritance_and_off() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var entries2: silly::RouteEntry<Route>[>..] = [];
    var segments2: silly::RouteSegment[>..] = [];
    var bytes2: u8[>..] = [];
    var r = silly::Router<Route> {
        entries: entries2,
        segments: segments2,
        bytes: bytes2,
        ..
    };
    let ht_global = "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    silly::basic_auth(r, "GlobalRealm", ht_global);
    silly::get(r, "/global", Route {
        tag: 1,
    });
    var plan = silly::prepare(r);
    assert(silly::plan_basic_auth_enabled(plan));

    let alice_auth = "Basic YWxpY2U6cGFzc3dvcmQ=";
    let bob_auth = "Basic Ym9iOnBhc3N3b3Jk";
    var app = App {
    };

    assert(dispatch_req(plan, "example.com", "/global", "", app) == 401);
    assert(app.handled == 0);

    assert(dispatch_req(plan, "example.com", "/global", alice_auth, app) == 200);
    assert(app.handled == 1);
    assert(app.last_user == "alice");
    assert(app.last_type == "Basic");

    assert(dispatch_req(plan, "example.com", "/.htpasswd", alice_auth, app) == 404);

    var r_off = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    silly::basic_auth(r_off, "GlobalRealm", ht_global);
    silly::basic_auth_off(r_off);
    silly::get(r_off, "/open", Route {
        tag: 3,
    });
    var plan_off = silly::prepare(r_off);
    assert(dispatch_req(plan_off, "example.com", "/open", "", app) == 200);
}

fn setup_deny_first(r: silly::Router<Route>&) {
    let ht = "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    silly::acl_deny(r, [silly::AclPredicateSpec {
        kind: silly::AclPredicateKind.Method,
        value: "GET",
    }], 403);
    silly::basic_auth(r, "Realm", ht);
    silly::get(r, "/item", Route {
        tag: 1,
    });
}

fn setup_satisfy_any(r: silly::Router<Route>&) {
    let ht = "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    silly::acl_allow(r, [silly::AclPredicateSpec {
        kind: silly::AclPredicateKind.Header,
        name: "X-Bypass",
        value: "1",
    }]);
    silly::acl_basic_auth(r, "AnyRealm", ht);
    silly::get(r, "/item", Route {
        tag: 2,
    });
}

fn test_acl_deny_and_satisfy_any() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var r_deny = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    setup_deny_first(r_deny);
    var plan_deny = silly::prepare(r_deny);
    var app = App {
    };
    assert(dispatch_req(plan_deny, "example.com", "/item", "", app) == 403);

    var entries2: silly::RouteEntry<Route>[>..] = [];
    var segments2: silly::RouteSegment[>..] = [];
    var bytes2: u8[>..] = [];
    var r = silly::Router<Route> {
        entries: entries2,
        segments: segments2,
        bytes: bytes2,
        ..
    };
    setup_satisfy_any(r);
    var plan = silly::prepare(r);

    var bypass_headers: silly::HeaderView[..] = [..4];
    bypass_headers.push(silly::HeaderView {
        name: "Host",
        value: "example.com",
    });
    bypass_headers.push(silly::HeaderView {
        name: "X-Bypass",
        value: "1",
    });
    var hf: silly::HeaderField[>..] = [];
    var hb: u8[>..] = [];
    var out: u8[>..] = [];
    var req_bypass = silly::Request {
        method: "GET",
        target: "/item",
        headers: bypass_headers,
    };
    var res_bypass = silly::Response {
        limits: silly::Limits {
        },
        header_fields: hf,
        header_bytes: hb,
        output: out,
        ..
    };
    var app_bypass = App {
    };
    var ctx_bypass = silly::Context<App, silly::NoStream> {
        request: req_bypass,
        response: res_bypass,
        app: app_bypass,
        ..
    };
    silly::dispatch_route_with_cleanup(plan, ctx_bypass, handle, cleanup);
    assert(ctx_bypass.response.status == 200);
    assert(app_bypass.handled == 1);

    assert(dispatch_req(plan, "example.com", "/item", "", app) == 401);
    assert(dispatch_req(plan, "example.com", "/item", "Basic YWxpY2U6cGFzc3dvcmQ=", app) == 200);
    assert(app.last_user == "alice");
}

fn test_error_doc_non_recursion() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var entries2: silly::RouteEntry<Route>[>..] = [];
    var segments2: silly::RouteSegment[>..] = [];
    var bytes2: u8[>..] = [];
    var r = silly::Router<Route> {
        entries: entries2,
        segments: segments2,
        bytes: bytes2,
        ..
    };
    let ht = "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    silly::basic_auth(r, "ErrRealm", ht);
    silly::error_doc(r, 401, "/err401");
    silly::get(r, "/secret", Route {
        tag: 1,
    });
    silly::get(r, "/err401", Route {
        tag: 2,
    });
    var plan = silly::prepare(r);
    var headers: silly::HeaderView[..] = [..4];
    headers.push(silly::HeaderView {
        name: "Host",
        value: "example.com",
    });
    var hf: silly::HeaderField[>..] = [];
    var hb: u8[>..] = [];
    var out: u8[>..] = [];
    var req = silly::Request {
        method: "GET",
        target: "/secret",
        headers: headers,
    };
    var res = silly::Response {
        limits: silly::Limits {
        },
        header_fields: hf,
        header_bytes: hb,
        output: out,
        ..
    };
    var app_val = App {
    };
    var ctx = silly::Context<App, silly::NoStream> {
        request: req,
        response: res,
        app: app_val,
        ..
    };
    silly::dispatch_route_with_cleanup(plan, ctx, handle, cleanup);
    assert(ctx.response.status == 401);
    assert(ctx.response.header_fields.len > 0);
}

fn run() {
    test_inheritance_and_off();
    test_acl_deny_and_satisfy_any();
    test_error_doc_non_recursion();
    print("basic_auth_router tests passed\n");
}

fn::main() {
    basic_auth_router_test::run();
}
