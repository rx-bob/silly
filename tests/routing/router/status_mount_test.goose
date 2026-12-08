namespace status_mount_test;

import quill from "../../../vendors/quill";
import route_test from "../route_test";
import silly from "../../..";

import std;

fn declare(router: silly::Router<route_test::Action>&) {
    router.scope("/ops") {
        group =>
        group.policy.automatic_options = true;
        group.status("/", route_test::Action.Static, silly::StatusOptions {
                modules: silly::STATUS_MAIN,
                ..
            });
        group.status("/private/", route_test::Action.Root, silly::StatusOptions {
                modules: silly::STATUS_EVENTS,
                duration_stats: true
            });
    };
    router.get("/ordinary", route_test::Action.Update);
}

fn verify(plan: silly::RoutePlan<route_test::Action>) {
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.status_modules == (silly::STATUS_MAIN | silly::STATUS_EVENTS));
    assert(plan.status_duration_stats);
    let paths: (const u8[:])[3] = ["/ops", "/ops/", "/ops/json"];
    for path in paths {
        route_test::selected(plan, "GET", path, route_test::Action.Static);
        route_test::selected(plan, "HEAD", path, route_test::Action.Static);
        assert(silly::match_route(plan, "OPTIONS", path).result == silly::RouteMatchResult.GeneratedOptions);
        assert(silly::match_route(plan, "POST", path).result == silly::RouteMatchResult.MethodNotAllowed);
    }
    let html = silly::match_route(plan, "GET", "/ops/private/");
    let json = silly::match_route(plan, "GET", "/ops/private/json?show=all");
    assert(plan.entries[html.route_id].status_view == silly::StatusView.Dashboard);
    assert(plan.entries[json.route_id].status_view == silly::StatusView.Json);
    assert(plan.entries[json.route_id].status_modules == silly::STATUS_EVENTS);
    let ordinary = silly::match_route(plan, "GET", "/ordinary");
    assert(plan.entries[ordinary.route_id].status_view == silly::StatusView.None);
    route_test::missing(plan, "GET", "/ops/private/random");
}

fn root_mount(router: silly::Router<route_test::Action>&) {
    router.status("/", route_test::Action.Static);
}

fn verify_root(plan: silly::RoutePlan<route_test::Action>) {
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.entries.len == 2);
    route_test::selected(plan, "GET", "/", route_test::Action.Static);
    route_test::selected(plan, "GET", "/json", route_test::Action.Static);
    route_test::missing(plan, "GET", "//json");
}

fn conflict(router: silly::Router<route_test::Action>&) {
    router.get("/ops/json", route_test::Action.Update);
    router.status("/ops", route_test::Action.Static);
}

fn verify_conflict(plan: silly::RoutePlan<route_test::Action>) {
    assert(plan.issue.error == silly::RouteError.DuplicateRoute);
}

fn::main() {
    route_test::with_plan(silly::RouteLimits {
        }, status_mount_test::declare, status_mount_test::verify);
    route_test::with_plan(silly::RouteLimits {
        }, status_mount_test::root_mount, status_mount_test::verify_root);
    route_test::with_plan(silly::RouteLimits {
        }, status_mount_test::conflict, status_mount_test::verify_conflict);
}
