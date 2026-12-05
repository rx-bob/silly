// Host scope validation, bounded limits and immutable prepared metadata checks.
namespace route_host_limits_test;

import quill from "../../vendors/quill";
import silly from "../../";

import std;

import.route_test_fixture;

fn define(router: silly::Router<route_test::Action>&) {
    router.get("/health", route_test::Action.Root);
    router.host("api") {
        api =>
        api.alias("api.silly.test");
        api.get("/health", route_test::Action.Static);
    };
    router.host("web") {
        web =>
        web.alias("web.silly.test");
        web.get("/health", route_test::Action.Static);
    };
}

// Alias names are exact portless reg-names bound once per scope on the implicit listener.
fn invalid_hosts() {
    let cases = ["", "*.example.test", "api.example.test:443", "[::1]", "[::1]:443", "api example.test",
        "api/example.test", "api%2Etest", "api\ttest"];
    for name in cases {
        var entries: silly::RouteEntry<route_test::Action>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var bytes: u8[>..] = [];
        var router = silly::Router<route_test::Action> {
            entries: entries,
            segments: segments,
            bytes: bytes,
            ..
        };
        router.alias(name);
        assert(router.issue.error == silly::RouteError.InvalidHost);
        assert(router.host_bindings.len == 0);
        assert(router.bytes.len == 0);
    }
    for name in["", "api example", "api/example", "*"] {
        var entries: silly::RouteEntry<route_test::Action>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var bytes: u8[>..] = [];
        var router = silly::Router<route_test::Action> {
            entries: entries,
            segments: segments,
            bytes: bytes,
            ..
        };
        silly::host(router, name) {
            site =>
            site.get("/health", route_test::Action.Static);
        };
        assert(router.issue.error == silly::RouteError.InvalidHost);
        assert(router.host_scopes.len == 0);
        assert(router.entries.len == 0);
    }
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.alias("api.example.test");
    router.alias("api.example.test");
    assert(router.issue.error == silly::RouteError.DuplicateHost);
    assert(router.host_bindings.len == 1);
    assert(router.bytes.len == "api.example.test".len);
}

// Limits bound named scopes; a failed block restores enclosing state.
fn scope_limits() {
    for limits in[silly::RouteLimits {
            host_scopes_max: 1,
            ..
        }, silly::RouteLimits {
            host_scopes_max: 0,
            ..
        }] {
        var entries: silly::RouteEntry<route_test::Action>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var bytes: u8[>..] = [];
        var router = silly::Router<route_test::Action> {
            entries: entries,
            segments: segments,
            bytes: bytes,
            limits: limits,
            ..
        };
        silly::host(router, "api") {
            api =>
            api.get("/health", route_test::Action.Static);
        };
        if limits.host_scopes_max == 0 {
            assert(router.host_scopes.len == 1);
        } else {
            assert(router.host_scopes.len == 2);
        }
        silly::host(router, "web") {
            web =>
            web.get("/health", route_test::Action.Static);
        };
        assert(router.issue.error == silly::RouteError.HostScopeLimit);
        assert(router.current_scope == 0);
        router.get("/late", route_test::Action.Root);
        let expected: i64 = if limits.host_scopes_max == 0 {
            0
        } else {
            1
        };
        assert(router.entries.len == expected);
        if limits.host_scopes_max == 1 {
            assert(router.entries[0].scope == 1);
        }
    }
}

// Limits bound bindings, name bytes, table caps and storage bytes.
fn binding_limits() {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: silly::RouteLimits {
            host_bindings_max: 1,
            ..
        },
        ..
    };
    router.alias("one.example.test");
    router.alias("two.example.test");
    assert(router.issue.error == silly::RouteError.HostBindingLimit);
    assert(router.host_bindings.len == 1);
    var long_entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var long_segments: silly::RouteSegment[>..] = [];
    var long_bytes: u8[>..] = [];
    var long_router = silly::Router<route_test::Action> {
        entries: long_entries,
        segments: long_segments,
        bytes: long_bytes,
        limits: silly::RouteLimits {
            host_bytes_max: 3,
            ..
        },
        ..
    };
    long_router.alias("long.example.test");
    assert(long_router.issue.error == silly::RouteError.InvalidHost);
    assert(long_router.bytes.len == 0);
    var tight_entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var tight_segments: silly::RouteSegment[>..] = [];
    var tight_bytes: u8[>..] = [];
    var tight = silly::Router<route_test::Action> {
        entries: tight_entries,
        segments: tight_segments,
        bytes: tight_bytes,
        limits: silly::RouteLimits {
            host_scopes_max: silly::HOST_SCOPES_MAX + 1,
            ..
        },
        ..
    };
    silly::get(tight, "/health", route_test::Action.Root);
    assert(tight.issue.error == silly::RouteError.InvalidLimits);
    var storage_entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var storage_segments: silly::RouteSegment[>..] = [];
    var storage_bytes: u8[>..] = [];
    var storage = silly::Router<route_test::Action> {
        entries: storage_entries,
        segments: storage_segments,
        bytes: storage_bytes,
        limits: silly::RouteLimits {
            storage_bytes_max: 8,
            ..
        },
        ..
    };
    storage.alias("api.example.test");
    assert(storage.issue.error == silly::RouteError.StorageLimit);
    assert(storage.host_bindings.len == 0);
}

// Repeated matching borrows immutable tables; nothing is registered or retained afterwards.
fn immutable() {
    var entries: silly::RouteEntry<route_test::Action>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<route_test::Action> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    define(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let before_bytes = plan.bytes.len;
    let before_entries = plan.entries.len;
    let before_bindings = plan.host_bindings.len;
    for step in 50 {
        let found = silly::match_host_route(plan, silly::HostContext {
                listener_id: 0,
                authority: if step % 2 == 0 {
                    "api.silly.test"
                } else {
                    "web.silly.test"
                }
            }, "GET", "/health");
        assert(found.result == silly::RouteMatchResult.Matched);
        let expected_id: i64 = if step % 2 == 0 {
            1
        } else {
            2
        };
        assert(found.route_id == expected_id);
    }
    assert(plan.bytes.len == before_bytes);
    assert(plan.entries.len == before_entries);
    assert(plan.host_bindings.len == before_bindings);
    assert(router.issue.error == silly::RouteError.None);
    router.alias("late.example.test");
    assert(router.issue.error == silly::RouteError.AlreadyPrepared);
    assert(plan.host_bindings.len == before_bindings);
}

fn::main() {
    route_host_limits_test::invalid_hosts();
    route_host_limits_test::scope_limits();
    route_host_limits_test::binding_limits();
    route_host_limits_test::immutable();
    print("host scope limits and immutability passed");
}
