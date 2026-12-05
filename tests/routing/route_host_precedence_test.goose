// Precedence, normalization, listener isolation, defaults and worker validation for host bindings.
namespace route_host_precedence_test;

import quill from "../../vendors/quill";
import silly from "../../";

import std;

import.route_test_fixture;

struct PrecedenceCase {
    listener_id: i64,
    authority: const u8[:],
    port: i64,
    status: silly::HostSelectStatus,
    scope_name: const u8[:],
}

fn declare_scopes(router: silly::Router<route_test::Action>&) {
    router.get("/root", route_test::Action.Root);
    router.host("exact_any") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
    router.host("exact_443") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
    router.host("exact_8443") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
    router.host("wild_sub") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
    router.host("wild_443") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
    router.host("wild_any") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
    router.host("literal_v6") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
    router.host("literal_v4") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
    router.host("admin") {
        s =>
        s.get("/x", route_test::Action.Static);
    };
}

fn bind_forward(router: silly::Router<route_test::Action>&) {
    router.bind_host(0, "exact_any", "api.example.com");
    router.bind_host(0, "exact_443", "api.example.com:443");
    router.bind_host(0, "exact_8443", "api.example.com:8443");
    router.bind_host(0, "wild_sub", "*.api.example.com");
    router.bind_host(0, "wild_443", "*.example.com:443");
    router.bind_host(0, "wild_any", "*.example.com");
    router.bind_host(0, "literal_v6", "[2001:DB8::1]:0");
    router.bind_host(0, "literal_v6", "[::1]:65535");
    router.bind_host(0, "literal_v4", "127.0.0.1:8080");
    router.bind_default_host(0, "wild_any");

    router.listener(1) {
        l1 =>
        l1.bind_host("admin", "API.Example.Com.");
        l1.default_host("");
    };
    router.bind_default_host(2, "admin");
    router.bind_host(3, "admin", "admin.example.com");
}

fn bind_reversed(router: silly::Router<route_test::Action>&) {
    router.bind_host(3, "admin", "admin.example.com");
    router.bind_default_host(2, "admin");
    router.listener(1) {
        l1 =>
        l1.default_host("");
        l1.bind_host("admin", "api.example.com");
    };
    router.bind_default_host(0, "wild_any");
    router.bind_host(0, "literal_v4", "127.0.0.1:8080");
    router.bind_host(0, "literal_v6", "[::1]:65535");
    router.bind_host(0, "literal_v6", "[2001:db8::1]:0");
    router.bind_host(0, "wild_any", "*.EXAMPLE.COM.");
    router.bind_host(0, "wild_443", "*.example.com:443");
    router.bind_host(0, "wild_sub", "*.api.example.com");
    router.bind_host(0, "exact_8443", "api.example.com:8443");
    router.bind_host(0, "exact_443", "api.example.com:443");
    router.bind_host(0, "exact_any", "API.Example.COM.");
}

fn check_cases(plan: silly::RoutePlan<route_test::Action>, cases: PrecedenceCase[:]) {
    for tc in cases {
        let sel = silly::host_select(plan, silly::HostContext {
                listener_id: tc.listener_id,
                authority: tc.authority,
                port: tc.port,
            });
        assert(sel.status == tc.status);
        if tc.status == silly::HostSelectStatus.Unmatched {
            assert(sel.scope == -1);
        } else {
            assert(silly::host_scope_name(plan, sel.scope) == tc.scope_name);
        }
    }
}

fn verify_cases(plan: silly::RoutePlan<route_test::Action>) {
    assert(plan.issue.error == silly::RouteError.None);
    verify_precedence_exact_and_wild(plan);
    verify_precedence_edge_cases(plan);
    verify_listener_cases(plan);
}

fn verify_precedence_exact_and_wild(plan: silly::RoutePlan<route_test::Action>) {
    check_cases(plan, [
        PrecedenceCase {
            listener_id: 0,
            authority: "api.example.com:443",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "exact_443",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "API.Example.COM.:80",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "exact_any",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "api.example.com",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "exact_any",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "v2.api.example.com:443",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "wild_sub",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "a.b.API.Example.COM.",
            port: 443,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "wild_sub",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "web.example.com:443",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "wild_443",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "web.example.com:8080",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "wild_any",
        },
        ]);
}

fn verify_precedence_edge_cases(plan: silly::RoutePlan<route_test::Action>) {
    check_cases(plan, [
        PrecedenceCase {
            listener_id: 0,
            authority: "example.com:443",
            port: -1,
            status: silly::HostSelectStatus.DefaultScope,
            scope_name: "wild_any",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "badexample.com:443",
            port: -1,
            status: silly::HostSelectStatus.DefaultScope,
            scope_name: "wild_any",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "api.example.com..",
            port: -1,
            status: silly::HostSelectStatus.DefaultScope,
            scope_name: "wild_any",
        },
        ]);
}

fn verify_listener_cases(plan: silly::RoutePlan<route_test::Action>) {
    check_cases(plan, [
        PrecedenceCase {
            listener_id: 0,
            authority: "[2001:db8::1]:0",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "literal_v6",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "[::1]:65535",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "literal_v6",
        },
        PrecedenceCase {
            listener_id: 0,
            authority: "127.0.0.1:8080",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "literal_v4",
        },
        PrecedenceCase {
            listener_id: 1,
            authority: "api.example.com:443",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "admin",
        },
        PrecedenceCase {
            listener_id: 1,
            authority: "other.example.com",
            port: -1,
            status: silly::HostSelectStatus.DefaultScope,
            scope_name: "",
        },
        PrecedenceCase {
            listener_id: 2,
            authority: "anything.example.com",
            port: -1,
            status: silly::HostSelectStatus.DefaultScope,
            scope_name: "admin",
        },
        PrecedenceCase {
            listener_id: 3,
            authority: "admin.example.com",
            port: -1,
            status: silly::HostSelectStatus.MatchedBinding,
            scope_name: "admin",
        },
        PrecedenceCase {
            listener_id: 3,
            authority: "unknown.example.com",
            port: -1,
            status: silly::HostSelectStatus.Unmatched,
            scope_name: "",
        },
        ]);
}

fn test_order_independence_and_worker_validation() {
    let limits = silly::RouteLimits {
        host_scopes_max: 12,
        host_bindings_max: 16,
        ..
    };
    var e1: silly::RouteEntry<route_test::Action>[>..] = [];
    var s1: silly::RouteSegment[>..] = [];
    var b1: u8[>..] = [];
    var r1 = silly::Router<route_test::Action> {
        entries: e1,
        segments: s1,
        bytes: b1,
        limits: limits,
        ..
    };
    declare_scopes(r1);
    bind_forward(r1);
    let p1 = silly::prepare(r1);
    verify_cases(p1);

    var e2: silly::RouteEntry<route_test::Action>[>..] = [];
    var s2: silly::RouteSegment[>..] = [];
    var b2: u8[>..] = [];
    var r2 = silly::Router<route_test::Action> {
        entries: e2,
        segments: s2,
        bytes: b2,
        limits: limits,
        ..
    };
    declare_scopes(r2);
    bind_reversed(r2);
    let p2 = silly::prepare(r2);
    verify_cases(p2);

    // Worker validation rejects bindings or defaults for inactive listener IDs.
    assert(silly::runtime_host_issue(p1, 4).error == silly::RouteError.None);
    assert(silly::runtime_host_issue(p1, 3).error == silly::RouteError.InvalidListener);
    assert(silly::runtime_host_issue(p1, 1).error == silly::RouteError.InvalidListener);
}

fn test_legacy_only() {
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
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let sel = silly::host_select(plan, silly::HostContext {
            listener_id: 0,
            authority: "any.example.com:8080",
        });
    assert(sel.status == silly::HostSelectStatus.LegacyScope);
    assert(sel.scope == 0);
    assert(silly::runtime_host_issue(plan, 1).error == silly::RouteError.None);
}

fn::main() {
    route_host_precedence_test::test_order_independence_and_worker_validation();
    route_host_precedence_test::test_legacy_only();
    print("host binding precedence, defaults and worker validation passed");
}
