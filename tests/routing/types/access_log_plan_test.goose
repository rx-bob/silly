namespace access_plan_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

enum Route {
    Home
}

fn define(router: silly::Router<Route>&, reverse: bool = false) {
    var path: u8[>..] = [];
    path.append("global");
    router.access_log(path);
    path.clear();
    path.append("changed");
    router.access_log("global");
    if reverse {
        define_other(router);
    }
    router.host("api") {
        api =>
        api.alias("api.example");
        api.policy = silly::RoutePolicy {
            method_not_allowed: true,
            ..
        };
        api.alias("alias.example");
        api.access_log("api");
        api.scope("/a") {
            a =>
            a.access_log("a");
            a.get("/root", Route.Home);
            a.scope("/nested") {
                nested =>
                nested.access_log("nested");
                nested.get("/page", Route.Home);
            };
        };
        api.scope("/a/b") {
            sibling =>
            sibling.access_log("a-b");
            sibling.get("/page", Route.Home);
        };
        api.scope("/ab") {
            sibling =>
            sibling.access_log("ab");
            sibling.get("/page", Route.Home);
        };
    };
    if !reverse {
        define_other(router);
    }
    router.bind_default_host(1, "api");
}

fn define_other(router: silly::Router<Route>&) {
    router.host("other") {
        other =>
        other.alias("other.example");
        other.access_log("other");
        other.get("/", Route.Home);
    };
}

fn recipients(plan: silly::RoutePlan<Route>&, host: silly::HostContext, target: u8[:], expected: i64[:]) {
    let selected = silly::host_select(plan, host);
    let matched = silly::match_host_route(plan, host, "GET", target);
    let logs = silly::effective_access_logs(plan.access_log, selected, target, matched.route_id);
    assert(logs.ids == expected);
}

fn scoped() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    define(router);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.access_log.declarations.len == 8);
    assert(plan.access_log.formats.len == 1);
    assert(plan.access_log.path_selections.len == 7);
    assert(plan.access_log.route_path_scopes.len == 5);
    assert(silly::access_log_path(plan.access_log, 0) == "global");
    assert(silly::access_log_path(plan.access_log, 1) == "global");
    let api = silly::HostContext {
        authority: "api.example",
        port: 80,
        ..
    };
    let alias = silly::HostContext {
        authority: "alias.example",
        port: 80,
        ..
    };
    let default_host = silly::HostContext {
        listener_id: 1,
        authority: "unknown",
        port: 80,
        ..
    };
    let other = silly::HostContext {
        authority: "other.example",
        port: 80,
        ..
    };
    let unknown = silly::HostContext {
        authority: "unknown",
        port: 80,
        ..
    };
    recipients(plan, api, "/a/root?q=1", [0, 1, 2, 3]);
    recipients(plan, alias, "/a/nested/page", [0, 1, 2, 3, 4]);
    recipients(plan, api, "/a/b/page", [0, 1, 2, 5]);
    recipients(plan, api, "/ab/page", [0, 1, 2, 6]);
    let generated = silly::match_host_route(plan, api, "POST", "/a/b/page");
    assert(generated.result == silly::RouteMatchResult.MethodNotAllowed);
    let generated_logs = silly::effective_access_logs(plan.access_log, silly::host_select(plan, api),
        "/a/b/page", generated.route_id);
    assert(generated_logs.ids == [0, 1, 2, 5]);
    recipients(plan, default_host, "/a/b/missing", [0, 1, 2, 5]);
    recipients(plan, other, "/", [0, 1, 7]);
    recipients(plan, unknown, "/a/root", [0, 1]);
    let invalid = silly::effective_access_logs(plan.access_log, silly::host_select(plan, api), "/invalid[");
    assert(invalid.ids == [0, 1, 2]);
    router.access_log("late");
    assert(router.issue.error == silly::RouteError.AlreadyPrepared);
}

fn invalid_format() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.access_log(silly::AccessLog {
            path: "ignored",
            format: "%{protocol}x",
            ..
        });
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.InvalidAccessLog);
    assert(plan.issue.access_log_directive == 0);
    assert(plan.issue.access_log_token == "%{protocol}x");
}

fn order_independence() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    define(router, true);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let host = silly::HostContext {
        authority: "api.example",
        port: 80,
        ..
    };
    let route = silly::match_host_route(plan, host, "GET", "/a/b/page");
    let selection = silly::effective_access_logs(plan.access_log, silly::host_select(plan, host),
        "/a/b/page", route.route_id);
    let expected = ["global", "global", "api", "a-b"];
    assert(selection.ids.len == expected.len);
    for index in expected.len {
        assert(silly::access_log_path(plan.access_log, selection.ids[index]) == expected[index]);
    }
}

fn no_access_scope_limit() {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: silly::RouteLimits {
            access_log_scopes_max: 1,
            ..
        },
        ..
    };
    router.scope("/a") {
        area =>
        area.get("/", Route.Home);
    };
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.access_log.declarations.len == 0);
}

fn::main() {
    access_plan_test::scoped();
    access_plan_test::invalid_format();
    access_plan_test::no_access_scope_limit();
    access_plan_test::order_independence();
}
