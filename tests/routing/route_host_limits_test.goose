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

// Binding patterns reject malformed wildcards, IP literals with wildcards/dots, bad ports and spaces.
fn invalid_hosts() {
    let cases = ["", "*", "*.", "*..example.test", "*example.test", "*.*.example.test", "foo*.example.test",
        "*.127.0.0.1", "127.0.0.1.", ".", "..example.test", "example..test", "example.test..", "api.example.test:",
        "api.example.test:65536", "api.example.test:abc", "[::1", "[::1]:", "[::1]:65536", "[*.1]",
        "api example.test", "api/example.test", "api%2Etest", "api\ttest"];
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
    router.alias("API.Example.Test.");
    assert(router.issue.error == silly::RouteError.DuplicateHost);
    assert(router.host_bindings.len == 1);
    assert(router.bytes.len == "api.example.test".len);
}

fn binding_errors() {
    var e1: silly::RouteEntry<route_test::Action>[>..] = [];
    var s1: silly::RouteSegment[>..] = [];
    var b1: u8[>..] = [];
    var r1 = silly::Router<route_test::Action> {
        entries: e1,
        segments: s1,
        bytes: b1,
        ..
    };
    r1.bind_host(0, "missing", "api.example.test");
    assert(r1.issue.error == silly::RouteError.UnknownHost);

    var e2: silly::RouteEntry<route_test::Action>[>..] = [];
    var s2: silly::RouteSegment[>..] = [];
    var b2: u8[>..] = [];
    var r2 = silly::Router<route_test::Action> {
        entries: e2,
        segments: s2,
        bytes: b2,
        ..
    };
    r2.host("api") {
        api =>
        api.default_host();
    };
    r2.default_host("");
    assert(r2.issue.error == silly::RouteError.MultipleDefaults);

    var e3: silly::RouteEntry<route_test::Action>[>..] = [];
    var s3: silly::RouteSegment[>..] = [];
    var b3: u8[>..] = [];
    var r3 = silly::Router<route_test::Action> {
        entries: e3,
        segments: s3,
        bytes: b3,
        ..
    };
    r3.bind_host(silly::HOST_LISTENERS_MAX, "", "api.example.test");
    assert(r3.issue.error == silly::RouteError.InvalidListener);

    var e4: silly::RouteEntry<route_test::Action>[>..] = [];
    var s4: silly::RouteSegment[>..] = [];
    var b4: u8[>..] = [];
    var r4 = silly::Router<route_test::Action> {
        entries: e4,
        segments: s4,
        bytes: b4,
        ..
    };
    r4.host("a") {
        a =>
        a.alias("*.Example.Test.:443");
    };
    r4.host("b") {
        b =>
        b.alias("*.example.test:443");
    };
    assert(r4.issue.error == silly::RouteError.DuplicateHost);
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
    route_host_limits_test::binding_errors();
    route_host_limits_test::scope_limits();
    route_host_limits_test::binding_limits();
    route_host_limits_test::immutable();
    print("host scope limits and immutability passed");
}
