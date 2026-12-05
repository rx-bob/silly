// Host scopes keep global route IDs while matching, duplicates and Allow stay inside one scope.
namespace route_host_test;

import quill from "../../vendors/quill";
import silly from "../../";

import std;

import.route_test_fixture;

// Two reusable host blocks declare the same method and path; the unscoped group keeps its routes.
fn site(router: silly::Router<route_test::Action>&) {
    router.get("/health", route_test::Action.Static);
    router.scope("/v1") {
        v1 =>
        v1.get("/items/:id", route_test::Action.Captured);
        v1.scope("/nested") {
            nested =>
            nested.get("/leaf", route_test::Action.Root);
        };
    };
}

fn define(router: silly::Router<route_test::Action>&) {
    router.get("/health", route_test::Action.Root);
    router.get("/public", route_test::Action.Fallback);
    router.host("api") {
        api =>
        api.alias("api.silly.test");
        api.alias("api.example.test");
        silly::host(api, "inner") {
            inner =>
            inner.alias("inner.silly.test");
            inner.get("/only-inner", route_test::Action.Update);
        };
        site(api);
        api.get("/after", route_test::Action.Update);
    };
    router.host("web") {
        web =>
        web.alias("web.silly.test");
        site(web);
        web.alias("localhost");
    };
    router.alias("public.example.test");
    router.get("/late", route_test::Action.CatchAll);
}

fn scopes(plan: silly::RoutePlan<route_test::Action>) {
    assert(plan.issue.error == silly::RouteError.None);
    // Global IDs follow registration order across scopes; the unscoped group is scope 0.
    assert(plan.entries.len == 11);
    assert(plan.host_scopes.len == 4);
    assert(plan.host_bindings.len == 6);
    assert(silly::host_scope_name(plan, 0) == "");
    assert(silly::host_scope_name(plan, 1) == "api");
    assert(silly::host_scope_name(plan, 2) == "inner");
    assert(silly::host_scope_name(plan, 3) == "web");
    let expected_scopes: i64[11] = [0, 0, 2, 1, 1, 1, 1, 3, 3, 3, 0];
    let expected_actions: route_test::Action[11] = [
        route_test::Action.Root, route_test::Action.Fallback, route_test::Action.Update,
        route_test::Action.Static, route_test::Action.Captured, route_test::Action.Root,
        route_test::Action.Update, route_test::Action.Static, route_test::Action.Captured,
        route_test::Action.Root, route_test::Action.CatchAll
    ];
    for id in plan.entries.len {
        assert(plan.entries[id].scope == expected_scopes[id]);
        assert(plan.entries[id].action == expected_actions[id]);
    }
    assert(silly::host_scope_route_count(plan, 0) == 3);
    assert(silly::host_scope_route_count(plan, 1) == 4);
    assert(silly::host_scope_route_count(plan, 2) == 1);
    assert(silly::host_scope_route_count(plan, 3) == 3);
    assert(silly::host_scope_route_count(plan, 4) == 0);
    assert(silly::host_scope_route_count(plan, -1) == 0);
    // Every scope chain covers exactly its own routes, whatever the interleaving.
    var chained: i64[4] = [0, 0, 0, 0];
    for scope in plan.host_scopes.len {
        var id = plan.host_scopes[scope].first_route;
        while id >= 0 {
            assert(plan.entries[id].scope == scope);
            chained[scope] += 1;
            let next = plan.entries[id].scope_next;
            assert(next == -1 || next > id);
            id = next;
        }
    }
    for scope in plan.host_scopes.len {
        assert(chained[scope] == silly::host_scope_route_count(plan, scope));
    }
    assert(chained[0] + chained[1] + chained[2] + chained[3] == plan.entries.len);
}

fn chains(plan: silly::RoutePlan<route_test::Action>) {
    let first: i64[4] = [0, 3, 2, 7];
    for scope in plan.host_scopes.len {
        assert(plan.host_scopes[scope].first_route == first[scope]);
        assert(plan.host_scopes[scope].last_route == scope_last(plan, scope));
    }
    assert(plan.entries[0].scope_next == 1);
    assert(plan.entries[1].scope_next == 10);
    assert(plan.entries[10].scope_next == -1);
    assert(plan.entries[3].scope_next == 4);
    assert(plan.entries[6].scope_next == -1);
    assert(plan.entries[2].scope_next == -1);
    assert(plan.entries[7].scope_next == 8);
    assert(plan.entries[9].scope_next == -1);
}

fn scope_last(plan: silly::RoutePlan<route_test::Action>, scope: i64) -> i64 {
    var id = plan.host_scopes[scope].first_route;
    while plan.entries[id].scope_next >= 0 {
        id = plan.entries[id].scope_next;
    }
    return id;
}

fn dispatch(plan: silly::RoutePlan<route_test::Action>) {
    // Two scopes both declare GET /health and select different global route IDs.
    route_test::host(plan, 0, "api.silly.test", "GET", "/health", route_test::Action.Static);
    route_test::host(plan, 0, "web.silly.test", "GET", "/health", route_test::Action.Static);
    let api = silly::match_host_route(plan, silly::HostContext {
            authority: "api.silly.test"
        }, "GET", "/health");
    let web = silly::match_host_route(plan, silly::HostContext {
            authority: "web.silly.test"
        }, "GET", "/health");
    let plain = silly::match_route(plan, "GET", "/health");
    assert(api.result == silly::RouteMatchResult.Matched);
    assert(web.result == silly::RouteMatchResult.Matched);
    assert(plain.result == silly::RouteMatchResult.Matched);
    assert(api.scope == 1);
    assert(web.scope == 3);
    assert(plain.scope == 0);
    assert(api.route_id == 3);
    assert(web.route_id == 7);
    assert(plain.route_id == 0);
    assert(api.route_id != web.route_id);
    assert(web.route_id != plain.route_id);
    // Aliases return the original route ID; ports on the request authority do not hide a name.
    route_test::host(plan, 0, "api.example.test", "GET", "/health", route_test::Action.Static);
    assert(silly::match_host_route(plan, silly::HostContext {
            authority: "api.example.test"
        }, "GET", "/health").route_id == api.route_id);
    assert(silly::match_host_route(plan, silly::HostContext {
            authority: "api.silly.test:8443"
        }, "GET", "/health").route_id == api.route_id);
    assert(silly::match_host_route(plan, silly::HostContext {
            authority: "localhost"
        }, "GET", "/health").route_id == web.route_id);
    // The unscoped alias binds scope 0: its routes answer under that name.
    let public = silly::match_host_route(plan, silly::HostContext {
            authority: "public.example.test"
        }, "GET", "/public");
    assert(public.result == silly::RouteMatchResult.Matched);
    assert(public.scope == 0);
    assert(public.route_id == 1);
}

fn dispatch_isolation(plan: silly::RoutePlan<route_test::Action>) {
    // A matched host owns its path miss; other scopes' routes never leak in.
    route_test::host_missing(plan, 0, "api.silly.test", "GET", "/public");
    route_test::host_missing(plan, 0, "api.silly.test", "GET", "/late");
    route_test::host_missing(plan, 0, "web.silly.test", "GET", "/after");
    route_test::host_missing(plan, 0, "web.silly.test", "GET", "/only-inner");
    route_test::host_missing(plan, 0, "api.silly.test", "GET", "/only-inner");
    route_test::host(plan, 0, "inner.silly.test", "GET", "/only-inner", route_test::Action.Update);
    route_test::host_missing(plan, 0, "inner.silly.test", "GET", "/health");
    route_test::host_missing(plan, 0, "api.silly.test", "GET", "/public");
    // Method/path-only matching keeps legacy behavior: it searches the unscoped group only.
    route_test::selected(plan, "GET", "/health", route_test::Action.Root);
    route_test::selected(plan, "GET", "/late", route_test::Action.CatchAll);
    route_test::missing(plan, "GET", "/after");
    route_test::missing(plan, "GET", "/v1/items/7");
    // Path scopes nest inside a host block and captures stay raw.
    route_test::host(plan, 0, "api.silly.test", "GET", "/v1/items/a%2Fb", route_test::Action.Captured);
    let items = silly::match_host_route(plan, silly::HostContext {
            authority: "api.silly.test"
        }, "GET", "/v1/items/a%2Fb?x=1");
    let id = silly::route_capture(plan, items.route_id, "/v1/items/a%2Fb?x=1", "id");
    assert(id.present);
    assert(id.value == "a%2Fb");
    route_test::host(plan, 0, "web.silly.test", "GET", "/v1/nested/leaf", route_test::Action.Root);
    route_test::host_missing(plan, 0, "api.silly.test", "GET", "/v1/nested/other");
    route_test::host_missing(plan, 0, "unknown.silly.test", "GET", "/v1/items/7");
    route_test::host_missing(plan, 0, "localhost", "GET", "/after");
    // Unknown, literal or foreign-listener authorities use the unscoped group.
    for authority in["unknown.silly.test", "[::1]", "[::1]:8080", ""] {
        let found = silly::match_host_route(plan, silly::HostContext {
                authority: authority
            }, "GET", "/health");
        assert(found.result == silly::RouteMatchResult.Matched);
        assert(found.scope == 0);
        assert(found.route_id == 0);
    }
    for listener in[1, 2, 3, -1] {
        let found = silly::match_host_route(plan, silly::HostContext {
                listener_id: listener,
                authority: "api.silly.test"
            }, "GET", "/health");
        assert(found.scope == 0);
        assert(found.route_id == 0);
    }
    // Generated method replies stay inside the selected scope.
    let api_options = silly::match_host_route(plan, silly::HostContext {
            authority: "api.silly.test"
        }, "OPTIONS", "/health");
    assert(api_options.result == silly::RouteMatchResult.NotFound);
    assert(api_options.scope == 1);
}

// Generated Allow lists only the selected scope's methods; the public helper stays unscoped.
fn allow_scoped() {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.get("/health", route_test::Action.Root);
    router.host("api") {
        api =>
        api.alias("api.silly.test");
        api.policy = silly::RoutePolicy {
            method_not_allowed: true,
            automatic_options: true,
        };
        api.post("/health", route_test::Action.Update);
        api.patch("/health", route_test::Action.Update);
    };
    router.host("web") {
        web =>
        web.alias("web.silly.test");
        web.delete("/health", route_test::Action.Fallback);
    };
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var allow0: u8[>..] = [];
    assert(silly::route_allow(allow0, plan, "/health", 64) == silly::ResponseError.None);
    assert(allow0 == "GET");
    var allow1: u8[>..] = [];
    assert(silly::route_allow_scoped(allow1, plan, 1, "/health", 64) == silly::ResponseError.None);
    assert(allow1 == "OPTIONS, PATCH, POST");
    var allow2: u8[>..] = [];
    assert(silly::route_allow_scoped(allow2, plan, 2, "/health", 64) == silly::ResponseError.None);
    assert(allow2 == "DELETE");
    var allow9: u8[>..] = [];
    assert(silly::route_allow_scoped(allow9, plan, 9, "/health", 64) == silly::ResponseError.None);
    assert(allow9.len == 0);
    let api = silly::match_host_route(plan, silly::HostContext {
            authority: "api.silly.test"
        }, "PUT", "/health");
    assert(api.result == silly::RouteMatchResult.MethodNotAllowed);
    assert(api.scope == 1);
    let web = silly::match_host_route(plan, silly::HostContext {
            authority: "web.silly.test"
        }, "PUT", "/health");
    assert(web.result == silly::RouteMatchResult.NotFound);
    assert(silly::match_route(plan, "PUT", "/health").result == silly::RouteMatchResult.NotFound);
}

// The same method and path may repeat across scopes but not within one scope.
fn duplicates() {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.get("/health", route_test::Action.Root);
    router.host("api") {
        api =>
        api.get("/health", route_test::Action.Static);
        api.scope("/v1") {
            v1 =>
            v1.get("/health", route_test::Action.Captured);
            v1.get("/:id", route_test::Action.Captured);
            v1.get("/health", route_test::Action.Update);
        };
    };
    router.host("web") {
        web =>
        web.get("/health", route_test::Action.Static);
    };
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.DuplicateRoute);
    assert(plan.issue.route_id == 4);
    assert(plan.issue.conflicting_route_id == 2);
    assert(plan.entries.len == 4);
    assert(silly::match_host_route(plan, silly::HostContext {
            authority: "api.silly.test"
        }, "GET", "/v1/health").result == silly::RouteMatchResult.InvalidPlan);
}

// Ambiguous captures are also scoped: the same shape under another scope is not a conflict.
fn ambiguous() {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.get("/:id/edit", route_test::Action.Captured);
    router.host("api") {
        api =>
        api.alias("api.silly.test");
        api.get("/:name/edit", route_test::Action.Captured);
        api.get("/:other/edit", route_test::Action.Update);
    };
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.AmbiguousCapture);
    assert(plan.issue.route_id == 2);
    assert(plan.issue.conflicting_route_id == 1);
}

fn::main() {
    route_test::with_plan(silly::RouteLimits {
        }, route_host_test::define, route_host_test::scopes);
    route_test::with_plan(silly::RouteLimits {
        }, route_host_test::define, route_host_test::chains);
    route_test::with_plan(silly::RouteLimits {
        }, route_host_test::define, route_host_test::dispatch);
    route_test::with_plan(silly::RouteLimits {
        }, route_host_test::define, route_host_test::dispatch_isolation);
    route_host_test::allow_scoped();
    route_host_test::duplicates();
    route_host_test::ambiguous();
    print("host scopes, aliases and scoped dispatch passed");
}
