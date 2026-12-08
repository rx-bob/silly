namespace prefix_plan_test;

import quill from "../../../../vendors/quill";
import route_test from "../../route_test";
import silly from "../../../..";

fn define(router: silly::Router<route_test::Action>&) {
    var path: u8[>..] = [];
    path.append("/assets");
    var actions: route_test::Action[>..] = [];
    actions.push(route_test::Action.Static);
    actions.push(route_test::Action.Root);
    router.prefix(path, actions);
    path.clear();
    path.append("/replaced");
    actions[0] = route_test::Action.Root;
}

fn verify(plan: silly::RoutePlan<route_test::Action>) {
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.entries.len == 1);
    assert(plan.entries[0].is_prefix);
    assert(plan.prefix_actions.len == 2);
    assert(plan.prefix_actions[0] == route_test::Action.Static);
    assert(plan.prefix_actions[1] == route_test::Action.Root);
    assert(silly::match_route(plan, "GET", "/assets/a").route_id == 0);
    assert(silly::match_route(plan, "GET", "/replaced/a").result == silly::RouteMatchResult.NotFound);
}

fn duplicate(router: silly::Router<route_test::Action>&) {
    router.prefix("/a/./b", [route_test::Action.Static]);
    router.prefix("/a/b", [route_test::Action.Root]);
}

fn empty(router: silly::Router<route_test::Action>&) {
    router.prefix("/empty", []);
}

fn prefix_action_limit() {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var actions = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: silly::RouteLimits {
            prefix_actions_max: 1,
            prefix_chain_actions_max: 2,
            ..
        },
    };
    silly::prefix(actions, "/one", [route_test::Action.Static]);
    silly::prefix(actions, "/two", [route_test::Action.Root]);
    assert(silly::prepare(actions).issue.error == silly::RouteError.PrefixActionLimit);
}

fn prefix_chain_limit() {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var chain = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: silly::RouteLimits {
            prefix_chain_actions_max: 1,
            ..
        },
    };
    silly::prefix(chain, "/one", [route_test::Action.Static, route_test::Action.Root]);
    assert(silly::prepare(chain).issue.error == silly::RouteError.PrefixChainLimit);
}

fn::main() {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    prefix_plan_test::define(router);
    prefix_plan_test::verify(silly::prepare(router));
    entries = [];
    segments = [];
    bytes = [];
    var conflict = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    prefix_plan_test::duplicate(conflict);
    assert(silly::prepare(conflict).issue.error == silly::RouteError.DuplicatePrefix);
    entries = [];
    segments = [];
    bytes = [];
    var no_actions = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    prefix_plan_test::empty(no_actions);
    assert(silly::prepare(no_actions).issue.error == silly::RouteError.EmptyPrefixChain);
    prefix_plan_test::prefix_action_limit();
    prefix_plan_test::prefix_chain_limit();
    prefix_plan_test::exact_limits();
    prefix_plan_test::scope_cases();
    prefix_plan_test::invalid_declarations();
    print("immutable prefix plans passed");
}

fn exact_limits() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: silly::RouteLimits {
            routes_max: 1,
            path_bytes_max: 4,
            storage_bytes_max: 4,
            segments_max: 1,
            prefix_actions_max: 2,
            prefix_chain_actions_max: 2,
            ..
        },
        ..
    };
    router.prefix("/one", [1, 2]);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.prefix_actions.len == 2);
    assert(plan.bytes.len == 4);
}

fn scope_cases() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.host("api.example.test") {
        host =>
        host.alias("api.example.test");
        host.scope("/mount") {
            path =>
            path.prefix("/item", [1, 2]);
        };
    };
    router.host("web.example.test") {
        host =>
        host.alias("web.example.test");
        host.prefix("/mount/item", [3]);
    };
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let api = silly::match_host_route(plan, silly::HostContext {
            authority: "api.example.test"
        },
        "GET", "/mount/item");
    let web = silly::match_host_route(plan, silly::HostContext {
            authority: "web.example.test"
        },
        "GET", "/mount/item");
    assert(api.result == silly::RouteMatchResult.Matched);
    assert(web.result == silly::RouteMatchResult.Matched);
    assert(api.scope != web.scope);
    assert(plan.prefix_actions[api.prefix_action_start] == 1);
    assert(plan.prefix_actions[web.prefix_action_start] == 3);
}

fn invalid_declarations() {
    for path in["/shop?size=small", "/shop#item", "/shop/%"] {
        assert(prefix_issue(path, silly::RouteLimits {
            }) == silly::RouteError.InvalidPath);
    }
    assert(prefix_issue("/one", silly::RouteLimits {
            routes_max: 0,
            ..
        }) == silly::RouteError.RouteLimit);
    assert(prefix_issue("/one", silly::RouteLimits {
            path_bytes_max: 3,
            ..
        }) == silly::RouteError.PathLimit);
    assert(prefix_issue("/one", silly::RouteLimits {
            storage_bytes_max: 3,
            ..
        }) == silly::RouteError.StorageLimit);
    assert(prefix_issue("/one/two", silly::RouteLimits {
            segments_max: 1,
            ..
        }) == silly::RouteError.SegmentLimit);
    captured_scope_rejected();
}

fn prefix_issue(path: u8[:], limits: silly::RouteLimits) -> silly::RouteError {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: limits,
        ..
    };
    router.prefix(path, [1]);
    return silly::prepare(router).issue.error;
}

fn captured_scope_rejected() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.scope("/users/:id") {
        scoped =>
        scoped.prefix("/files", [1]);
    };
    assert(silly::prepare(router).issue.error == silly::RouteError.InvalidPath);
}
