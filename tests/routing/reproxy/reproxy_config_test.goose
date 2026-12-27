import quill from "../../../vendors/quill";
import silly from "../../..";

fn sub_bad_delegations(sub: silly::Router<i64>&) {
    sub.max_delegations(3);
}

fn scope_on(s: silly::Router<i64>&) {
    s.reproxy(true);
    s.get("/leaf", 3);
}

fn host_h1(h: silly::Router<i64>&) {
    h.reproxy(false);
    h.get("/off", 2);
    silly::scope(h, "/on", scope_on);
}

fn test_bit_packing_and_defaults() {
    var e1: silly::RouteEntry<i64>[>..] = [];
    var s1: silly::RouteSegment[>..] = [];
    var b1: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: e1,
        segments: s1,
        bytes: b1,
        ..
    };
    router.get("/a", 1);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(!silly::plan_reproxy_enabled(plan));
    assert(!silly::plan_remote_reproxy_enabled(plan));
    assert(silly::plan_max_delegations(plan) == 5);
    assert(silly::plan_max_reprocesses(plan) == 5);

    var e2: silly::RouteEntry<i64>[>..] = [];
    var s2: silly::RouteSegment[>..] = [];
    var b2: u8[>..] = [];
    var r2 = silly::Router<i64> {
        entries: e2,
        segments: s2,
        bytes: b2,
        ..
    };
    r2.max_delegations(12);
    r2.max_reprocesses(9);
    r2.reproxy(true);
    r2.reproxy_remote_enabled(true);
    r2.get("/a", 1);
    let p2 = silly::prepare(r2);
    assert(p2.issue.error == silly::RouteError.None);
    assert(silly::plan_reproxy_enabled(p2));
    assert(silly::plan_remote_reproxy_enabled(p2));
    assert(silly::plan_max_delegations(p2) == 12);
    assert(silly::plan_max_reprocesses(p2) == 9);
}

fn test_max_delegations_validation() {
    var e1: silly::RouteEntry<i64>[>..] = [];
    var s1: silly::RouteSegment[>..] = [];
    var b1: u8[>..] = [];
    var r_neg = silly::Router<i64> {
        entries: e1,
        segments: s1,
        bytes: b1,
        ..
    };
    r_neg.max_delegations(-1);
    assert(r_neg.issue.error == silly::RouteError.InvalidPolicy);

    var e2: silly::RouteEntry<i64>[>..] = [];
    var s2: silly::RouteSegment[>..] = [];
    var b2: u8[>..] = [];
    var r_hi = silly::Router<i64> {
        entries: e2,
        segments: s2,
        bytes: b2,
        ..
    };
    r_hi.max_delegations(65);
    assert(r_hi.issue.error == silly::RouteError.InvalidPolicy);

    var e3: silly::RouteEntry<i64>[>..] = [];
    var s3: silly::RouteSegment[>..] = [];
    var b3: u8[>..] = [];
    var r_scope = silly::Router<i64> {
        entries: e3,
        segments: s3,
        bytes: b3,
        ..
    };
    silly::scope(r_scope, "/sub", sub_bad_delegations);
    assert(r_scope.issue.error == silly::RouteError.InvalidPolicy);
}

fn test_scope_inheritance_and_all_off() {
    var e1: silly::RouteEntry<i64>[>..] = [];
    var s1: silly::RouteSegment[>..] = [];
    var b1: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: e1,
        segments: s1,
        bytes: b1,
        ..
    };
    router.reproxy(true);
    router.get("/root", 1);
    silly::host(router, "h1.example", host_h1);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(silly::plan_reproxy_enabled(plan));
    let leaf_root = silly::header_rewrite_leaf(plan, 0, 0, "/root");
    let leaf_off = silly::header_rewrite_leaf(plan, 1, 1, "/off");
    let leaf_on = silly::header_rewrite_leaf(plan, 1, 2, "/on/leaf");
    assert(silly::reproxy_enabled_for_leaf(plan, leaf_root));
    assert(!silly::reproxy_enabled_for_leaf(plan, leaf_off));
    assert(silly::reproxy_enabled_for_leaf(plan, leaf_on));

    var e2: silly::RouteEntry<i64>[>..] = [];
    var s2: silly::RouteSegment[>..] = [];
    var b2: u8[>..] = [];
    var r_off = silly::Router<i64> {
        entries: e2,
        segments: s2,
        bytes: b2,
        ..
    };
    r_off.reproxy(true);
    r_off.reproxy(false);
    r_off.get("/a", 1);
    let p_off = silly::prepare(r_off);
    assert(p_off.issue.error == silly::RouteError.None);
    assert(!silly::plan_reproxy_enabled(p_off));
}

fn test_url_validation_and_target_resolution() {
    assert(silly::valid_reproxy_url("/internal/file.txt?v=1"));
    assert(silly::valid_reproxy_url("http://127.0.0.1:8080/data"));
    assert(silly::valid_reproxy_url("https://example.com/a/b"));
    assert(!silly::valid_reproxy_url(""));
    assert(!silly::valid_reproxy_url("//evil.example/x"));
    assert(!silly::valid_reproxy_url("file:///etc/passwd"));
    assert(!silly::valid_reproxy_url("ftp://example.com/a"));
    assert(!silly::valid_reproxy_url("http://*.example.com/a"));
    assert(!silly::valid_reproxy_url("/bad\r\nHeader: x"));
    assert(!silly::valid_reproxy_url("/bad#frag"));
    assert(!silly::valid_reproxy_url("/bad\\path"));
    assert(!silly::valid_reproxy_url("/bad path"));
}

fn test_target_resolution() {
    var e1: silly::RouteEntry<i64>[>..] = [];
    var s1: silly::RouteSegment[>..] = [];
    var b1: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: e1,
        segments: s1,
        bytes: b1,
        ..
    };
    router.reproxy(true);
    router.get("/dest", 10);
    router.post("/dest", 11);
    let plan = silly::prepare(router);
    var out = silly::ReproxyTarget {
    };
    let ok_int = silly::resolve_reproxy_target(plan, silly::ReproxyTargetInput {
        url: "/dest?k=1",
        orig_scope: 0,
        orig_status: 200,
        orig_method: "POST",
        orig_host: silly::HostContext {
            authority: "localhost",
        },
        is_tls: false,
    }, out);
    assert(ok_int);
    assert(out.kind == silly::ReproxyTargetKind.Internal);
    assert(out.route_id == 0);
    assert(!out.preserve_body);
    assert(out.method_buf[..out.method_len] == "GET");

    let ok_307 = silly::resolve_reproxy_target(plan, silly::ReproxyTargetInput {
        url: "/dest",
        orig_scope: 0,
        orig_status: 307,
        orig_method: "POST",
        orig_host: silly::HostContext {
            authority: "localhost",
        },
        is_tls: false,
    }, out);
    assert(ok_307);
    assert(out.kind == silly::ReproxyTargetKind.Internal);
    assert(out.route_id == 1);
    assert(out.preserve_body);
    assert(out.method_buf[..out.method_len] == "POST");

    let ok_rem = silly::resolve_reproxy_target(plan, silly::ReproxyTargetInput {
        url: "http://127.0.0.1:9999/remote",
        orig_scope: 0,
        orig_status: 200,
        orig_method: "POST",
        orig_host: silly::HostContext {
            authority: "localhost",
        },
        is_tls: false,
    }, out);
    assert(ok_rem);
    assert(out.kind == silly::ReproxyTargetKind.Remote);
    assert(out.route_id == silly::REPROXY_REMOTE_ROUTE_ID);
    assert(out.method_buf[..out.method_len] == "GET");
    assert(out.target_buf[..out.target_len] == "http://127.0.0.1:9999/remote");
}

fn test_header_stripping_and_cookies() {
    var f1: silly::HeaderField[>..] = [];
    var hb1: u8[>..] = [];
    var out1: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        phase: silly::ResponsePhase.Prepared,
        header_fields: f1,
        header_bytes: hb1,
        output: out1,
        ..
    };
    silly::add_header(resp, "X-Reproxy-URL", "/dest");
    silly::add_header(resp, "x-reproxy-url", "/dup");
    silly::add_header(resp, "Set-Cookie", "a=1; Path=/");
    silly::add_header(resp, "X-Other", "keep");

    var slot = silly::ReproxySlot {
    };
    silly::snapshot_reproxy_set_cookies(slot, resp);
    assert(slot.cookie_count == 1);

    var url_buf: u8[silly::REPROXY_URL_BYTES_MAX] = [0; silly::REPROXY_URL_BYTES_MAX];
    var url_len: i64 = 0;
    assert(silly::find_and_strip_reproxy_url(resp, url_buf, url_len));
    assert(url_buf[..url_len] == "/dest");
    assert(resp.header_fields.len == 2);

    var f2: silly::HeaderField[>..] = [];
    var hb2: u8[>..] = [];
    var out2: u8[>..] = [];
    var final_resp = silly::Response {
        limits: silly::Limits {
        },
        phase: silly::ResponsePhase.Prepared,
        header_fields: f2,
        header_bytes: hb2,
        output: out2,
        ..
    };
    silly::add_header(final_resp, "Set-Cookie", "b=2; Path=/");
    silly::merge_reproxy_set_cookies(slot, final_resp);
    assert(final_resp.header_fields.len == 2);
}

fn main() {
    test_bit_packing_and_defaults();
    test_max_delegations_validation();
    test_scope_inheritance_and_all_off();
    test_url_validation_and_target_resolution();
    test_target_resolution();
    test_header_stripping_and_cookies();
}
