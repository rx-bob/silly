namespace location_rewrite_test;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.header_forwarding;
import client.location_rewrite;

fn target_for(up: const u8[:], mount: const u8[:] = "/app", scheme: const u8[:] = "https",
    auth: const u8[:] = "public.example.com") -> silly_client::LocationRewriteTarget {
        return silly_client::LocationRewriteTarget {
            public_scheme: scheme,
            public_authority: auth,
            mount_prefix: mount,
            upstream_url: up,
            ..
        };
    }

fn test_passthrough_cases() {
    let t = target_for("http://127.0.0.1:8080/v1");
    let unchanged: const u8[:][14] = [
        "",
        "/login",
        "next/step",
        "../up",
        "?x=1",
        "#section",
        "//other.example/x",
        "ftp://127.0.0.1:8080/v1/x",
        "mailto:test@example.com",
        "urn:isbn:0451450523",
        "http://user@127.0.0.1:8080/v1/x",
        "http://127.0.0.1:8080/v1/has space",
        "http://127.0.0.1:8080:/v1/x",
        "http://127.0.0.1:0/v1/x",
    ];
    for item in unchanged {
        let res = silly_client::rewrite_location(item, t);
        assert(!res.rewritten);
        assert(res.value == item);
    }
    let bad_port = silly_client::rewrite_location("http://127.0.0.1:99999/v1/x", t);
    assert(!bad_port.rewritten);
    let unrelated = silly_client::rewrite_location("http://other.example:8080/v1/x", t);
    assert(!unrelated.rewritten);
    let wrong_scheme = silly_client::rewrite_location("https://127.0.0.1:8080/v1/x", t);
    assert(!wrong_scheme.rewritten);
}

fn test_ports_and_ipv6() {
    // Default ports :80 and :443
    let t_http = target_for("http://backend.internal/v1");
    let r1 = silly_client::rewrite_location("HTTP://BACKEND.INTERNAL.:80/v1/auth?a=1#h", t_http);
    assert(r1.rewritten);
    assert(r1.value == "https://public.example.com/app/auth?a=1#h");

    let r_mismatch = silly_client::rewrite_location("http://backend.internal:8080/v1/auth", t_http);
    assert(!r_mismatch.rewritten);
    let r_cross = silly_client::rewrite_location("http://backend.internal:443/v1/auth", t_http);
    assert(!r_cross.rewritten);

    let t_https = target_for("https://backend.internal:443/v1");
    let r2 = silly_client::rewrite_location("https://backend.internal/v1/done", t_https);
    assert(r2.rewritten);
    assert(r2.value == "https://public.example.com/app/done");

    // IPv6 canonicalization
    let t_v6 = target_for("http://[::1]:8080/v1");
    let r3 = silly_client::rewrite_location("http://[0:0:0:0:0:0:0:1]:8080/v1/ok", t_v6);
    assert(r3.rewritten);
    assert(r3.value == "https://public.example.com/app/ok");

    let t_v6_def = target_for("http://[2001:db8::1]/v1");
    let r4 = silly_client::rewrite_location("http://[2001:0DB8:0:0:0:0:0:1]:80/v1/ok", t_v6_def);
    assert(r4.rewritten);
    assert(r4.value == "https://public.example.com/app/ok");

    // Empty public_authority suppresses rewriting
    let t_empty_auth = target_for("http://127.0.0.1:8080/v1", "/app", "https", "");
    let r_empty = silly_client::rewrite_location("http://127.0.0.1:8080/v1/ok", t_empty_auth);
    assert(!r_empty.rewritten);
}

fn test_boundaries_and_mounts() {
    let t_v1 = target_for("http://127.0.0.1:8080/v1", "/app");
    // /v10 must NOT match /v1
    let r_v10 = silly_client::rewrite_location("http://127.0.0.1:8080/v10/items", t_v1);
    assert(!r_v10.rewritten);

    let r_exact = silly_client::rewrite_location("http://127.0.0.1:8080/v1", t_v1);
    assert(r_exact.rewritten);
    assert(r_exact.value == "https://public.example.com/app");

    let r_slash = silly_client::rewrite_location("http://127.0.0.1:8080/v1/", t_v1);
    assert(r_slash.rewritten);
    assert(r_slash.value == "https://public.example.com/app/");

    // Trailing slash on mount_prefix should never produce //
    let t_mount_slash = target_for("http://127.0.0.1:8080/v1", "/app/");
    let r_ms = silly_client::rewrite_location("http://127.0.0.1:8080/v1/next?x=1", t_mount_slash);
    assert(r_ms.rewritten);
    assert(r_ms.value == "https://public.example.com/app/next?x=1");

    // Root mount_prefix "/"
    let t_root_mount = target_for("http://127.0.0.1:8080/v1", "/");
    let r_rm = silly_client::rewrite_location("http://127.0.0.1:8080/v1/next", t_root_mount);
    assert(r_rm.rewritten);
    assert(r_rm.value == "https://public.example.com/next");

    // Upstream root "/" and empty path ""
    let t_up_empty = target_for("http://127.0.0.1:8080", "/app");
    let r_ue = silly_client::rewrite_location("http://127.0.0.1:8080?q=1", t_up_empty);
    assert(r_ue.rewritten);
    assert(r_ue.value == "https://public.example.com/app/?q=1");

    let t_up_slash = target_for("http://127.0.0.1:8080/v1/", "/app/");
    let r_us = silly_client::rewrite_location("http://127.0.0.1:8080/v1/items", t_up_slash);
    assert(r_us.rewritten);
    assert(r_us.value == "https://public.example.com/app/items");
}

fn test_proxy_host_and_unix() {
    let t_inc = silly_client::LocationRewriteTarget {
        public_scheme: "https",
        public_authority: "public.example.com:8443",
        mount_prefix: "/legacy",
        upstream_url: "http://127.0.0.1:8080/v1",
        host_mode: silly_client::ProxyHost.Incoming,
        incoming_authority: "public.example.com:8443",
    };
    let r1 = silly_client::rewrite_location("http://public.example.com:8443/v1/login", t_inc);
    assert(r1.rewritten);
    assert(r1.value == "https://public.example.com:8443/legacy/login");

    // Backend stripped port -> default port 80 fallback still matches
    let r2 = silly_client::rewrite_location("http://public.example.com/v1/login", t_inc);
    assert(r2.rewritten);
    assert(r2.value == "https://public.example.com:8443/legacy/login");

    // Physical upstream fallback still matches
    let r3 = silly_client::rewrite_location("http://127.0.0.1:8080/v1/login", t_inc);
    assert(r3.rewritten);
    assert(r3.value == "https://public.example.com:8443/legacy/login");

    // Unrelated host stays untouched
    let r4 = silly_client::rewrite_location("http://evil.example/v1/login", t_inc);
    assert(!r4.rewritten);

    // Unix backend canonicalizes to localhost
    let t_unix = target_for("http://[unix:/tmp/silly-test.sock]/v1", "/app");
    let r_unix = silly_client::rewrite_location("http://localhost/v1/home#top", t_unix);
    assert(r_unix.rewritten);
    assert(r_unix.value == "https://public.example.com/app/home#top");
}

fn test_forward_headers_rewrite_and_limit() {
    var fwd = silly_client::ForwardHeaders {
    };
    assert(silly_client::append_forward_header(fwd, "X-Keep", "1"));
    assert(silly_client::append_forward_header(fwd, "location", "http://127.0.0.1:8080/v1/a"));
    assert(silly_client::append_forward_header(fwd, "Location", "http://other.example/b"));
    assert(silly_client::append_forward_header(fwd, "LOCATION", "http://127.0.0.1:8080/v1/c"));
    assert(silly_client::has_location_header(fwd.fields, fwd.bytes));

    let t = target_for("http://127.0.0.1:8080/v1", "/edge", "https", "api.example.com");
    assert(silly_client::rewrite_response_locations(fwd, t) == silly_client::ClientError.None);
    assert(silly_client::forward_header(fwd, 0).value == "1");
    assert(silly_client::forward_header(fwd, 1).value == "https://api.example.com/edge/a");
    assert(silly_client::forward_header(fwd, 2).value == "http://other.example/b");
    assert(silly_client::forward_header(fwd, 3).value == "https://api.example.com/edge/c");

    // Overflow returns ClientError.Limit
    var big = silly_client::ForwardHeaders {
    };
    var filler: u8[>..] = [];
    for _ in 16301 {
        filler.push('a');
    }
    assert(silly_client::append_forward_header(big, "X-Pad", filler));
    assert(silly_client::append_forward_header(big, "Location", "http://127.0.0.1:8080/v1/x"));
    let t_long = target_for("http://127.0.0.1:8080/v1", "/very-long-mount-prefix", "https",
        "very-long-public-authority.example.com");
    assert(silly_client::rewrite_response_locations(big, t_long) == silly_client::ClientError.Limit);
}

struct MountCaptureApp {
    mount: u8[>..] = [],
}

fn capture_mount_handler(ctx: silly::Context<MountCaptureApp, silly::NoStream> & , action: i64) {
    ctx.app.mount.append(ctx.mount_prefix);
    assert(silly::respond_text(ctx, 200, "ok") == silly::ResponseError.None);
}

fn dispatch_mount(plan: silly::RoutePlan<i64>&, target: u8[:], host_header: u8[:] = "") -> MountCaptureApp {
    var app = MountCaptureApp {
    };
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var views: silly::HeaderView[>..] = [];
    if host_header.len > 0 {
        let lim = silly::HeaderLimits {
        };
        assert(silly::append_header(fields, bytes, "Host", host_header, lim) == silly::HeaderResult.Ok);
        views.push(silly::HeaderView {
            name: bytes[fields[0].name_start..fields[0].name_start + fields[0].name_bytes],
            value: bytes[fields[0].value_start..fields[0].value_start + fields[0].value_bytes],
        });
    }
    var req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        host: host_header,
        method: "GET",
        target: target,
        headers: views,
        ..
    };
    var out_fields: silly::HeaderField[>..] = [];
    var out_bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var resp = silly::Response {
        header_fields: out_fields,
        header_bytes: out_bytes,
        output: output,
        ..
    };
    var ctx = silly::Context<MountCaptureApp, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
        ..
    };
    silly::dispatch_route(plan, ctx, capture_mount_handler);
    return app;
}

fn test_mount_prefix_propagation() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.get("/exact", 1);
    router.prefix("/app", [3]);
    router.prefix("/slash/", [4]);
    router.prefix("/", [2]);
    router.host("api.example.com") {
        host =>
            host.alias("api.example.com");
        host.prefix("/edge", [5]);
    };
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    assert(dispatch_mount(plan, "/exact").mount == "");
    assert(dispatch_mount(plan, "/other").mount == "/");
    assert(dispatch_mount(plan, "/app/items").mount == "/app");
    assert(dispatch_mount(plan, "/slash/items").mount == "/slash/");
    assert(dispatch_mount(plan, "/edge/x", "api.example.com").mount == "/edge");
    assert(dispatch_mount(plan, "https://api.example.com/edge/x").mount == "/edge");
}

fn::main() {
    location_rewrite_test::test_passthrough_cases();
    location_rewrite_test::test_ports_and_ipv6();
    location_rewrite_test::test_boundaries_and_mounts();
    location_rewrite_test::test_proxy_host_and_unix();
    location_rewrite_test::test_forward_headers_rewrite_and_limit();
    location_rewrite_test::test_mount_prefix_propagation();
    print("location rewrite unit tests passed");
}
