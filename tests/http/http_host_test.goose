// Authority syntax checks remain pure Goose and independent of DNS/network availability.
namespace http_host_test;

import quill from "../../vendors/quill";
import silly from "../../";

import std;

fn valid_hosts() {
    for value in["localhost", "example.test:80", "example.test.:65535", "127.0.0.1:0", "percent%2dname",
        "[::]", "[::1]:8080", "[2001:db8::1]", "[1:2:3:4:5:6:7:8]", "[::ffff:192.0.2.1]",
        "[1:2:3:4:5:6:192.0.2.1]", "[v1.example:token]:443", "[Vf.host]"] {
        if !silly::valid_host(value) {
            print("unexpected authority rejection: ", value);
            assert(false);
        }
    }
}

fn invalid_hosts() {
    for value in["", ":80", "host:", "host:+80", "host:65536", "host:999999999999999999999",
        "host:80:90", "bad host", "bad\thost", "user@host", "host/path", "host?query", "host#fragment",
        "a,b", "host%", "host%0", "host%GG", "[]", "[1]", "[::1", "[::1]extra", "[::1]:",
        "[1:2:3:4:5:6:7]", "[1:2:3:4:5:6:7:8:9]", "[1:2:3:4:5:6:7::8]", "[::1::2]",
        "[:::1]", "[1:::]", "[12345::]", "[gg::]", "[::ffff:256.1.2.3]", "[::ffff:01.2.3.4]",
        "[::ffff:1.2.3]", "[::ffff:1.2.3.4:5]", "[v.host]", "[v1.]", "[v1.host%20]",
        "[fe80::1%eth0]"] {
        if silly::valid_host(value) {
            print("unexpected authority acceptance: ", value);
            assert(false);
        }
    }
}

fn target_syntax() {
    for target in["HTTP://example.test/path?x=%2f", "HtTpS://[::1]:443/path", "/path?raw=%GG"] {
        let line = str("GET ", target, " HTTP/1.1");
        let parsed = silly::parse_request_line(line);
        assert(parsed.result == silly::HeadResult.Complete);
        assert(parsed.target == target);
    }
    let invalid = "\"<>^`{|}\\#";
    for index in invalid.len {
        let target = str("/bad", invalid[index..index + 1], "path");
        let line = str("GET ", target, " HTTP/1.1");
        let parsed = silly::parse_request_line(line);
        assert(parsed.result == silly::HeadResult.BadRequest);
    }
    for target in["/bad[path", "/bad]path", "/?x=[value]", "http://host/bad[path",
        "http://[::1]/?x=value]", "https://host?x=[value"] {
        let line = str("GET ", target, " HTTP/1.1");
        let parsed = silly::parse_request_line(line);
        assert(parsed.result == silly::HeadResult.BadRequest);
    }
}

fn head_authority() {
    var fields: silly::HeaderView[>..] = [];
    var index: silly::HeaderIndexEntry[>..] = [];
    let limits = silly::Limits {
        ..
    };

    // Origin-form retains Host and derives port from listener transport scheme.
    let origin = silly::parse_head("GET /health HTTP/1.1\r\nHost: Api.Silly.Test\r\n\r\n", fields, index, limits);
    assert(origin.result == silly::HeadResult.Complete);
    assert(origin.target_form == silly::TargetForm.Origin);
    assert(origin.target_scheme == silly::TargetScheme.None);
    assert(origin.host == "Api.Silly.Test");
    let plain_ctx = silly::effective_host_context(origin, 0, false);
    assert(plain_ctx.authority == "Api.Silly.Test");
    assert(plain_ctx.port == 80);
    let tls_ctx = silly::effective_host_context(origin, 0, true);
    assert(tls_ctx.authority == "Api.Silly.Test");
    assert(tls_ctx.port == 443);

    // Absolute-form authority and scheme win over differing Host.
    fields.clear();
    index.clear();
    let abs_http = silly::parse_head("GET http://api.silly.test/health HTTP/1.1\r\nHost: web.silly.test:8443\r\n\r\n",
        fields, index, limits);
    assert(abs_http.result == silly::HeadResult.Complete);
    assert(abs_http.target_form == silly::TargetForm.Absolute);
    assert(abs_http.target_scheme == silly::TargetScheme.Http);
    assert(abs_http.authority == "api.silly.test");
    assert(abs_http.host == "web.silly.test:8443");
    let abs_http_ctx = silly::effective_host_context(abs_http, 0, true);
    assert(abs_http_ctx.authority == "api.silly.test");
    assert(abs_http_ctx.port == 80);

    fields.clear();
    index.clear();
    let abs_https = silly::parse_head("GET https://tls.silly.test/health HTTP/1.1\r\nHost: web.silly.test\r\n\r\n",
        fields, index, limits);
    assert(abs_https.result == silly::HeadResult.Complete);
    assert(abs_https.target_scheme == silly::TargetScheme.Https);
    let abs_https_ctx = silly::effective_host_context(abs_https, 0, false);
    assert(abs_https_ctx.authority == "tls.silly.test");
    assert(abs_https_ctx.port == 443);
}

struct AdmissionCase {
    raw: const u8[:],
    listener_id: i64,
    is_tls: bool,
    status: i32,
    route_id: i64,
    cap: i64,
}

fn check_admission(plan: silly::RoutePlan<i64>&, tc: AdmissionCase) {
    var fields: silly::HeaderView[>..] = [];
    var index: silly::HeaderIndexEntry[>..] = [];
    let parsed = silly::parse_head(tc.raw, fields, index, silly::Limits {
            ..
        });
    assert(parsed.result == silly::HeadResult.Complete);
    let adm = silly::body_admission(plan, parsed, 1024,
        silly::effective_host_context(parsed, tc.listener_id, tc.is_tls));
    assert(adm.status == tc.status);
    if tc.status == 0 {
        assert(adm.route_id == tc.route_id);
        assert(adm.cap == tc.cap);
    }
}

fn run_admission_cases(plan: silly::RoutePlan<i64>&) {
    let cases: AdmissionCase[6] = [
        AdmissionCase {
            raw: "POST /upload HTTP/1.1\r\nHost: app.silly.test\r\n\r\n",
            listener_id: 0,
            is_tls: true,
            status: 0,
            route_id: 0,
            cap: 16,
        },
        AdmissionCase {
            raw: "POST /upload HTTP/1.1\r\nHost: app.silly.test:8443\r\n\r\n",
            listener_id: 0,
            is_tls: true,
            status: 0,
            route_id: 1,
            cap: 64,
        },
        AdmissionCase {
            raw: "GET /upload HTTP/1.1\r\nHost: unknown.silly.test\r\n\r\n",
            listener_id: 0,
            is_tls: false,
            status: 421,
            route_id: -1,
            cap: 1024,
        },
        AdmissionCase {
            raw: "GET /missing HTTP/1.1\r\nHost: app.silly.test:8443\r\n\r\n",
            listener_id: 0,
            is_tls: true,
            status: 404,
            route_id: -1,
            cap: 1024,
        },
        AdmissionCase {
            raw: "POST /upload HTTP/1.0\r\n\r\n",
            listener_id: 0,
            is_tls: false,
            status: 400,
            route_id: -1,
            cap: 1024,
        },
        AdmissionCase {
            raw: "POST /upload HTTP/1.0\r\n\r\n",
            listener_id: 1,
            is_tls: false,
            status: 0,
            route_id: 0,
            cap: 16,
        },
    ];
    for tc in cases {
        check_admission(plan, tc);
    }
}

fn host_admission_ports() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.host("std_tls") {
        s =>
        s.post("/upload", 1, silly::RouteOptions {
                body_bytes_max: 16,
                ..
            });
    };
    router.host("alt_tls") {
        s =>
        s.post("/upload", 2, silly::RouteOptions {
                body_bytes_max: 64,
                ..
            });
    };
    router.bind_host(0, "std_tls", "app.silly.test:443");
    router.bind_host(0, "alt_tls", "app.silly.test:8443");
    router.bind_host(1, "std_tls", "app.silly.test:443");
    router.bind_default_host(1, "std_tls");
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    run_admission_cases(plan);
}

fn::main() {
    http_host_test::valid_hosts();
    http_host_test::invalid_hosts();
    http_host_test::target_syntax();
    http_host_test::head_authority();
    http_host_test::host_admission_ports();
    print("HTTP authority syntax passed");
}
