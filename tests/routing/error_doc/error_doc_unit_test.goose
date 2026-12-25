import quill from "../../../vendors/quill";
import silly from "../../..";

fn test_status_and_url_validation() {
    assert(!silly::valid_error_doc_status(200));
    assert(!silly::valid_error_doc_status(399));
    assert(silly::valid_error_doc_status(400));
    assert(silly::valid_error_doc_status(404));
    assert(silly::valid_error_doc_status(500));
    assert(silly::valid_error_doc_status(599));
    assert(!silly::valid_error_doc_status(600));

    assert(silly::valid_error_doc_url("/404.html"));
    assert(silly::valid_error_doc_url("/errors/50x.html?src=1"));
    assert(silly::valid_error_doc_url("http://example.com/404.html"));
    assert(silly::valid_error_doc_url("https://example.com:8443/500.html"));

    assert(!silly::valid_error_doc_url(""));
    assert(!silly::valid_error_doc_url("//evil.com/404.html"));
    assert(!silly::valid_error_doc_url("http://*.example.com/404.html"));
    assert(!silly::valid_error_doc_url("http://*/404.html"));
    assert(!silly::valid_error_doc_url("/err/*/404.html"));
    assert(!silly::valid_error_doc_url("/bad\r\nHeader: x"));
    assert(!silly::valid_error_doc_url("/bad space"));
    assert(!silly::valid_error_doc_url("/bad#frag"));
    assert(!silly::valid_error_doc_url("/bad\\path"));
}

fn setup_scoped_path(r: silly::Router<i64>&) {
    r.error_doc(404, "/api-404.html");
    r.get("/item", 2);
}

fn setup_scoped_host(r: silly::Router<i64>&) {
    r.error_doc(404, "/host-404.html");
    r.get("/page", 1);
    r.scope("/api", setup_scoped_path);
}

fn test_scope_inheritance_and_duplicates() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var r = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    r.error_doc(404, "/global-404.html");
    r.error_docs([500, 502], "/global-50x.html");
    r.host("app", setup_scoped_host);
    r.bind_host(0, "app", "app.example.com");
    let plan = silly::prepare(r);
    assert(plan.issue.error == silly::RouteError.None);
    assert(silly::plan_error_docs_enabled(plan));

    let global_leaf = silly::header_rewrite_leaf(plan, 0, -1, "/");
    let g404 = silly::error_doc_lookup(plan, global_leaf, 404);
    assert(g404.found);
    assert(g404.url == "/global-404.html");
    let g502 = silly::error_doc_lookup(plan, global_leaf, 502);
    assert(g502.found);
    assert(g502.url == "/global-50x.html");
    assert(!silly::error_doc_lookup(plan, global_leaf, 200).found);

    let host_sel = silly::host_select(plan, silly::HostContext {
        listener_id: 0,
        authority: "app.example.com",
        port: 80,
    });
    assert(host_sel.status == silly::HostSelectStatus.MatchedBinding);
    let host_leaf = silly::header_rewrite_leaf(plan, host_sel.scope, -1, "/page");
    assert(silly::error_doc_lookup(plan, host_leaf, 404).url == "/host-404.html");
    assert(silly::error_doc_lookup(plan, host_leaf, 500).url == "/global-50x.html");

    let api_leaf = silly::header_rewrite_leaf(plan, host_sel.scope, -1, "/api/item");
    assert(silly::error_doc_lookup(plan, api_leaf, 404).url == "/api-404.html");
    assert(silly::error_doc_lookup(plan, api_leaf, 502).url == "/global-50x.html");

    var dup_entries: silly::RouteEntry<i64>[>..] = [];
    var dup_segments: silly::RouteSegment[>..] = [];
    var dup_bytes: u8[>..] = [];
    var dup = silly::Router<i64> {
        entries: dup_entries,
        segments: dup_segments,
        bytes: dup_bytes,
        ..
    };
    dup.error_doc(404, "/a.html");
    dup.error_doc(404, "/b.html");
    let dup_plan = silly::prepare(dup);
    assert(dup_plan.issue.error == silly::RouteError.InvalidPolicy);

    var ext_entries: silly::RouteEntry<i64>[>..] = [];
    var ext_segments: silly::RouteSegment[>..] = [];
    var ext_bytes: u8[>..] = [];
    var ext = silly::Router<i64> {
        entries: ext_entries,
        segments: ext_segments,
        bytes: ext_bytes,
        ..
    };
    ext.error_doc(404, "http://unconfigured.example.com/404.html");
    let ext_plan = silly::prepare(ext);
    assert(ext_plan.issue.error == silly::RouteError.InvalidPolicy);
}

fn find_header(resp: silly::Response&, name: const u8[:]) -> const u8[:] {
    let count = resp.header_fields.len - resp.trailer_count;
    for index in count {
        let field = resp.header_fields[index];
        let fname = resp.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if silly::header_name_equal(fname, name) {
            return resp.header_bytes[field.value_start..field.value_start + field.value_bytes];
        }
    }
    return "";
}

fn count_header(resp: silly::Response&, name: const u8[:]) -> i64 {
    var total: i64 = 0;
    let count = resp.header_fields.len - resp.trailer_count;
    for index in count {
        let field = resp.header_fields[index];
        let fname = resp.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if silly::header_name_equal(fname, name) {
            total += 1;
        }
    }
    return total;
}

fn test_metadata_merge_and_fallback() {
    var orig_fields: silly::HeaderField[>..] = [];
    var orig_bytes: u8[>..] = [];
    var orig_out: u8[>..] = [];
    var orig = silly::Response {
        limits: silly::Limits {
        },
        header_fields: orig_fields,
        header_bytes: orig_bytes,
        output: orig_out,
    };
    assert(silly::begin_response(orig, 405) == silly::ResponseError.None);
    assert(silly::add_header(orig, "Allow", "GET, HEAD") == silly::ResponseError.None);
    assert(silly::add_header(orig, "Set-Cookie", "orig=1") == silly::ResponseError.None);
    assert(silly::add_header(orig, "X-Orig", "keep") == silly::ResponseError.None);
    assert(silly::add_header(orig, "Content-Type", "text/plain") == silly::ResponseError.None);
    assert(silly::add_header(orig, "Content-Encoding", "gzip") == silly::ResponseError.None);
    assert(silly::append_body(orig, "orig-err") == silly::ResponseError.None);
    assert(silly::prepare_response(orig) == silly::ResponseError.None);

    var slot = silly::ErrorDocSlot {
    };
    silly::snapshot_error_doc_orig(slot, orig);

    var doc_fields: silly::HeaderField[>..] = [];
    var doc_bytes: u8[>..] = [];
    var doc_out: u8[>..] = [];
    var doc = silly::Response {
        limits: silly::Limits {
        },
        header_fields: doc_fields,
        header_bytes: doc_bytes,
        output: doc_out,
    };
    assert(silly::begin_response(doc, 200) == silly::ResponseError.None);
    assert(silly::add_header(doc, "Content-Type", "text/html") == silly::ResponseError.None);
    assert(silly::add_header(doc, "Content-Language", "en") == silly::ResponseError.None);
    assert(silly::add_header(doc, "Set-Cookie", "doc=2") == silly::ResponseError.None);
    assert(silly::add_header(doc, "ETag", "\"abc\"") == silly::ResponseError.None);
    assert(silly::add_header(doc, "Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT") == silly::ResponseError.None);
    assert(silly::add_header(doc, "Cache-Control", "max-age=60") == silly::ResponseError.None);
    assert(silly::add_header(doc, "Vary", "Accept-Encoding") == silly::ResponseError.None);
    assert(silly::add_header(doc, "X-Doc", "drop") == silly::ResponseError.None);
    assert(silly::append_body(doc, "<h1>405</h1>") == silly::ResponseError.None);
    assert(silly::prepare_response(doc) == silly::ResponseError.None);

    assert(silly::merge_error_doc_buffered(orig, doc));
    assert(orig.status == 405);
    assert(orig.output == "<h1>405</h1>");
    assert(find_header(orig, "Allow") == "GET, HEAD");
    assert(find_header(orig, "X-Orig") == "keep");
    assert(find_header(orig, "Content-Type") == "text/html");
    assert(find_header(orig, "Content-Language") == "en");
    assert(count_header(orig, "Set-Cookie") == 2);
    assert(find_header(orig, "Content-Encoding") == "");
    assert(find_header(orig, "ETag") == "");
    assert(find_header(orig, "Last-Modified") == "");
    assert(find_header(orig, "Cache-Control") == "");
    assert(find_header(orig, "Vary") == "");
    assert(find_header(orig, "X-Doc") == "");

    silly::restore_error_doc_fallback(slot, orig);
    assert(orig.status == 405);
    assert(orig.output == "orig-err");
    assert(find_header(orig, "Content-Type") == "text/plain");
    assert(count_header(orig, "Set-Cookie") == 1);
}

fn dispatch_handler(ctx: silly::Context<silly::NoState, silly::NoStream> & , route: i64) {
    if route == 1 {
        let _ = silly::begin_response(ctx.response, 200);
        let _ = silly::add_header(ctx.response, "Content-Type", "text/html");
        let _ = silly::add_header(ctx.response, "ETag", "\"err404\"");
        let _ = silly::append_body(ctx.response, "custom-404");
        let _ = silly::prepare_response(ctx.response);
    } else if route == 2 {
        let _ = silly::begin_response(ctx.response, 500);
        let _ = silly::append_body(ctx.response, "doc-500");
        let _ = silly::prepare_response(ctx.response);
    } else if route == 3 {
        let _ = silly::begin_response(ctx.response, 404);
        let _ = silly::add_header(ctx.response, "X-Orig", "yes");
        let _ = silly::append_body(ctx.response, "orig-404");
        let _ = silly::prepare_response(ctx.response);
    }
}

fn test_buffered_dispatch_404(plan: silly::RoutePlan<i64>&) {
    var app = silly::NoState {
    };
    var req = silly::Request {
        method: "POST",
        target: "/fail",
        ..
    };
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: bytes,
        output: out,
    };
    let _ = silly::begin_response(resp, 404);
    let _ = silly::add_header(resp, "X-Orig", "yes");
    let _ = silly::append_body(resp, "orig-404");
    let _ = silly::prepare_response(resp);

    silly::dispatch_buffered_error_doc<i64, silly::NoState, silly::NoStream>(
        plan, req, resp, app, 0, dispatch_handler, silly::endpoint_cleanup);
    assert(resp.status == 404);
    assert(resp.output == "custom-404");
    assert(find_header(resp, "X-Orig") == "yes");
    assert(find_header(resp, "Content-Type") == "text/html");
    assert(find_header(resp, "ETag") == "");
}

fn test_buffered_dispatch_500_fallback(plan: silly::RoutePlan<i64>&) {
    var app = silly::NoState {
    };
    var req = silly::Request {
        method: "POST",
        target: "/fail",
        ..
    };
    var fields2: silly::HeaderField[>..] = [];
    var bytes2: u8[>..] = [];
    var out2: u8[>..] = [];
    var resp2 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields2,
        header_bytes: bytes2,
        output: out2,
    };
    let _ = silly::begin_response(resp2, 500);
    let _ = silly::append_body(resp2, "orig-500");
    let _ = silly::prepare_response(resp2);

    silly::dispatch_buffered_error_doc<i64, silly::NoState, silly::NoStream>(
        plan, req, resp2, app, 0, dispatch_handler, silly::endpoint_cleanup);
    assert(resp2.status == 500);
    assert(resp2.output == "orig-500");
}

fn test_buffered_dispatch_and_fallback() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var rbytes: u8[>..] = [];
    var r = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: rbytes,
        ..
    };
    r.error_doc(404, "/err404");
    r.error_doc(500, "/err500");
    r.get("/err404", 1);
    r.get("/err500", 2);
    r.get("/fail", 3);
    var plan = silly::prepare(r);
    assert(plan.issue.error == silly::RouteError.None);
    test_buffered_dispatch_404(plan);
    test_buffered_dispatch_500_fallback(plan);
}

fn main() {
    test_status_and_url_validation();
    test_scope_inheritance_and_duplicates();
    test_metadata_merge_and_fallback();
    test_buffered_dispatch_and_fallback();
}
