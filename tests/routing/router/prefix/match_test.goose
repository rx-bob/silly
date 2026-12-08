namespace prefix_match_test;

import quill from "../../../../vendors/quill";
import route_test from "../../route_test";
import silly from "../../../..";

fn define(router: silly::Router<route_test::Action>&) {
    router.prefix("/", [route_test::Action.Root]);
    router.prefix("/assets", [route_test::Action.Static]);
    router.prefix("/assets/", [route_test::Action.Captured]);
    router.prefix("/assets/icons", [route_test::Action.Update]);
    router.prefix("/encoded/part", [route_test::Action.CatchAll]);
    router.prefix("/percent/%25", [route_test::Action.Fallback]);
}

fn verify(plan: silly::RoutePlan<route_test::Action>) {
    let nested = silly::match_route(plan, "GET", "/assets/icons/new");
    assert(nested.result == silly::RouteMatchResult.Matched);
    assert(plan.prefix_actions[nested.prefix_action_start] == route_test::Action.Update);
    let slash = silly::match_route(plan, "GET", "/assets/item");
    assert(plan.prefix_actions[slash.prefix_action_start] == route_test::Action.Captured);
    let exact = silly::match_route(plan, "GET", "/assets");
    assert(plan.prefix_actions[exact.prefix_action_start] == route_test::Action.Static);
    let old = silly::match_route(plan, "GET", "/assets-old");
    assert(plan.prefix_actions[old.prefix_action_start] == route_test::Action.Root);
    assert(silly::match_route(plan, "GET", "/assetsx/item").route_id == 0);
    assert(plan.prefix_actions[silly::match_route(plan, "GET", "/assetsx/item").prefix_action_start]
        == route_test::Action.Root);
    assert(plan.prefix_actions[silly::match_route(plan, "GET", "/encoded%2Fpart/item").prefix_action_start]
        == route_test::Action.CatchAll);
    assert(plan.prefix_actions[silly::match_route(plan, "GET", "/percent/%25").prefix_action_start]
        == route_test::Action.Fallback);
    assert(plan.prefix_actions[silly::match_route(plan, "GET", "/percent/%").prefix_action_start]
        == route_test::Action.Fallback);
    let absolute = silly::match_route(plan, "GET", "http://example.test/assets/icons/a?q=%2F");
    assert(plan.prefix_actions[absolute.prefix_action_start] == route_test::Action.Update);
}

fn normalized_without_root(router: silly::Router<route_test::Action>&) {
    router.prefix("/shop/icons", [route_test::Action.Update]);
    router.prefix("/shop/file.", [route_test::Action.Static]);
}

fn verify_normalized(plan: silly::RoutePlan<route_test::Action>) {
    assert(silly::match_route(plan, "GET", "/shop/./icons").result == silly::RouteMatchResult.Matched);
    assert(silly::match_route(plan, "GET", "/shop/old/../icons").result == silly::RouteMatchResult.Matched);
    let encoded = silly::match_route(plan, "GET", "/shop/%69cons/photo");
    assert(encoded.result == silly::RouteMatchResult.Matched);
    assert(encoded.raw_suffix_start == 13);
    assert(silly::match_route(plan, "GET", "/shop/file.").result == silly::RouteMatchResult.Matched);
    assert(silly::match_route(plan, "GET", "/shop//icons").result == silly::RouteMatchResult.NotFound);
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
    prefix_match_test::define(router);
    prefix_match_test::verify(silly::prepare(router));
    entries = [];
    segments = [];
    bytes = [];
    var normalized = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    prefix_match_test::normalized_without_root(normalized);
    prefix_match_test::verify_normalized(silly::prepare(normalized));
    prefix_match_test::legacy_precedence();
    print("normalized prefix matching passed");
}

fn legacy_precedence() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.prefix("/", [1]);
    router.any("/", 2);
    router.get("/capture/:id", 3);
    router.prefix("/capture", [4]);
    router.any("/legacy/*rest", 5);
    router.prefix("/legacy/deep", [6]);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(silly::match_route(plan, "GET", "/").route_id == 1);
    let captured = silly::match_route(plan, "GET", "/capture/%69d");
    assert(captured.route_id == 2);
    let captures = silly::route_captures(plan, captured.route_id, "/capture/%69d");
    assert(silly::param(captures, "id").value == "%69d");
    assert(silly::match_route(plan, "GET", "/legacy/deep").route_id == 4);
}
