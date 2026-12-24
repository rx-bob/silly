namespace expiry_runtime_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn field_vector(response: silly::Response&) -> u8[>..] {
    var vector: u8[>..] = [];
    for index in silly::response_head_count(response) {
        let field = silly::header_view(response.header_fields, response.header_bytes, index);
        for byte in field.name {
            vector.push(silly::header_lower(byte));
        }
        vector.push(':');
        vector.append(field.value);
        vector.push('\n');
    }
    return vector;
}

fn apply_path(
    plan: silly::RoutePlan<i64>,
    status: i32,
    path: u8[:],
    initial_cc: u8[:],
) -> u8[>..], bool {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: bytes,
        output: output,
        ..
    };
    assert(silly::begin_response(response, status) == silly::ResponseError.None);
    if initial_cc.len > 0 {
        assert(silly::add_header(response, "Cache-Control", initial_cc) == silly::ResponseError.None);
    }
    let leaf = silly::header_rewrite_leaf(plan, 0, -1, path);
    let prog = silly::header_rewrite_program(plan, leaf, silly::HeaderRewritePhase.Final);
    assert(silly::apply_header_rewrite(response, prog) == silly::ResponseError.None);
    return field_vector(response), silly::response_has_no_transform(response);
}

fn check_header_rewrite_precedence() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.expires_spec("1 hour");
    router.scope("/set") {
        s => {
            s.rewrite_header(silly::HeaderRewrite.Set, "Cache-Control", "no-store");
            s.get("/x", 1);
        }
    }
    router.scope("/unset") {
        s => {
            s.remove_header("Cache-Control");
            s.get("/x", 2);
        }
    }
    router.scope("/append") {
        s => {
            s.rewrite_header(silly::HeaderRewrite.Append, "Cache-Control", "immutable");
            s.get("/x", 3);
        }
    }
    router.scope("/merge") {
        s => {
            s.rewrite_header(silly::HeaderRewrite.Merge, "Cache-Control", "public");
            s.get("/x", 4);
        }
    }
    router.scope("/setifempty") {
        s => {
            s.rewrite_header(silly::HeaderRewrite.SetIfEmpty, "Cache-Control", "private");
            s.get("/x", 5);
        }
    }
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let v_set, _ = apply_path(plan, 200, "/set/x", "");
    assert(v_set == "cache-control:no-store\n");
    let v_unset, _ = apply_path(plan, 200, "/unset/x", "");
    assert(v_unset == "");
    let v_app, _ = apply_path(plan, 200, "/append/x", "");
    assert(v_app == "cache-control:max-age=3600, immutable\n");
    let v_merge, _ = apply_path(plan, 200, "/merge/x", "");
    assert(v_merge == "cache-control:max-age=3600, public\n");
    let v_sie, _ = apply_path(plan, 200, "/setifempty/x", "");
    assert(v_sie == "cache-control:max-age=3600\n");
    let v_404, _ = apply_path(plan, 404, "/setifempty/x", "");
    assert(v_404 == "cache-control:private\n");
}

fn check_sse_status_and_compression_interaction() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.expires_spec("1 day");
    router.get("/sse", 1);
    router.scope("/sse-off") {
        s => {
            s.expires_off();
            s.get("/stream", 2);
        }
    }
    router.get("/notransform", 3);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    let sse_out, _ = apply_path(plan, 200, "/sse", "no-cache");
    assert(sse_out == "cache-control:no-cache, max-age=86400\n");
    let off_out, _ = apply_path(plan, 200, "/sse-off/stream", "no-cache");
    assert(off_out == "cache-control:no-cache\n");
    let nt_out, has_nt = apply_path(plan, 200, "/notransform", "no-transform");
    assert(nt_out == "cache-control:no-transform, max-age=86400\n");
    assert(has_nt);
}

fn check_early_hints_untouched() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var route_bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: route_bytes,
        ..
    };
    router.expires_spec("1 day");
    router.rewrite_header(silly::HeaderRewrite.Add, "Link", "</app.css>; rel=preload", silly::HeaderRewritePhase.Early);
    router.get("/", 1);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let leaf = silly::header_rewrite_leaf(plan, 0, -1, "/");
    let early = silly::header_rewrite_program(plan, leaf, silly::HeaderRewritePhase.Early);
    assert(early.commands.len == 1);
    assert(early.commands[0].operation == silly::HeaderRewrite.Add);
    let final = silly::header_rewrite_program(plan, leaf, silly::HeaderRewritePhase.Final);
    assert(final.commands.len == 1);
    assert(final.commands[0].operation == silly::HeaderRewrite.Expires);
}

fn::main() {
    expiry_runtime_test::check_header_rewrite_precedence();
    expiry_runtime_test::check_sse_status_and_compression_interaction();
    expiry_runtime_test::check_early_hints_untouched();
    print("expiry runtime tests passed");
}
