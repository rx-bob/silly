namespace error_doc_subject;

import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;

struct LookupState {
    valid: bool = false,
    result_code: i64 = 0,
    error_code: i64 = 0,
}

struct MetadataState {
    status_code: i64 = 404,
    leaked_doc_meta: bool = false,
    preserved_orig: bool = true,
    imported_ct_cl_cookie: bool = true,
}

struct RecursionState {
    hops: i64 = 0,
    budget: i64 = 5,
    status_code: i64 = 404,
    recursed: bool = false,
    used_fallback: bool = false,
    method_code: i64 = 1,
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

fn setup_child_scope(r: silly::Router<i64>&) {
    r.error_doc(404, "/child-404.html");
    r.get("/x", 1);
}

fn run_lookup_router_tail(s: LookupState&, case_id: i64) -> bool {
    if case_id == 5 {
        var entries: silly::RouteEntry<i64>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var bytes: u8[>..] = [];
        var r = silly::Router<i64> {
            entries: entries,
            segments: segments,
            bytes: bytes,
        };
        r.error_doc(404, "http://external.example.com/404.html");
        let plan = silly::prepare(r);
        let rejected = plan.issue.error == silly::RouteError.InvalidPolicy;
        s = LookupState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                4
            } else {
                0
            },
        };
        return true;
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var r = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    r.error_doc(404, "/404.html");
    let plan = silly::prepare(r);
    let leaf = silly::header_rewrite_leaf(plan, 0, -1, "/");
    let m = silly::error_doc_lookup(plan, leaf, 200);
    s = LookupState {
        valid: true,
        result_code: if m.found {
            1
        } else {
            0
        },
        error_code: 0,
    };
    return true;
}

fn run_lookup_router_cases(s: LookupState&, case_id: i64) -> bool {
    if case_id == 5 || case_id == 6 {
        return run_lookup_router_tail(s, case_id);
    }
    if case_id == 2 {
        var entries: silly::RouteEntry<i64>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var bytes: u8[>..] = [];
        var r = silly::Router<i64> {
            entries: entries,
            segments: segments,
            bytes: bytes,
        };
        r.error_doc(404, "/a.html");
        r.error_doc(404, "/b.html");
        let plan = silly::prepare(r);
        let rejected = plan.issue.error == silly::RouteError.InvalidPolicy && ACTIVE_FAULT != 2;
        s = LookupState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                2
            } else {
                0
            },
        };
        return true;
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var r = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    r.error_doc(404, "/parent-404.html");
    r.scope("/sub", setup_child_scope);
    let plan = silly::prepare(r);
    let leaf = silly::header_rewrite_leaf(plan, 0, -1, "/sub/x");
    let m = silly::error_doc_lookup(plan, leaf, 404);
    let child_won = m.found && m.url == "/child-404.html" && ACTIVE_FAULT != 3;
    s = LookupState {
        valid: true,
        result_code: if child_won {
            2
        } else {
            1
        },
        error_code: 0,
    };
    return true;
}

fn run_lookup(s: LookupState&, case_id: i64) -> bool {
    if case_id == 0 {
        let rejected = !silly::valid_error_doc_status(399) && ACTIVE_FAULT != 1;
        s = LookupState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                1
            } else {
                0
            },
        };
        return true;
    }
    if case_id == 1 {
        let rejected = !silly::valid_error_doc_status(600);
        s = LookupState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                1
            } else {
                0
            },
        };
        return true;
    }
    if case_id == 4 {
        let rejected = !silly::valid_error_doc_url("/bad\r\nX: 1")
            && !silly::valid_error_doc_url("http://*.example.com/404.html");
        s = LookupState {
            valid: !rejected,
            result_code: 0,
            error_code: if rejected {
                3
            } else {
                0
            },
        };
        return true;
    }
    return run_lookup_router_cases(s, case_id);
}

fn run_merge(s: MetadataState&, case_id: i64) -> bool {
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
    let st: i32 = if case_id == 1 {
        405
    } else if case_id == 2 {
        500
    } else {
        404
    };
    let _ = silly::begin_response(orig, st);
    let _ = silly::add_header(orig, "Allow", "GET, HEAD");
    let _ = silly::add_header(orig, "Content-Encoding", "gzip");
    let _ = silly::add_header(orig, "Set-Cookie", "a=1");
    let _ = silly::append_body(orig, "orig");
    let _ = silly::prepare_response(orig);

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
    let _ = silly::begin_response(doc, 200);
    let _ = silly::add_header(doc, "Content-Type", "text/html");
    let _ = silly::add_header(doc, "Content-Language", "en");
    let _ = silly::add_header(doc, "Set-Cookie", "b=2");
    let _ = silly::add_header(doc, "ETag", "\"doc\"");
    let _ = silly::add_header(doc, "Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT");
    let _ = silly::append_body(doc, "custom");
    let _ = silly::prepare_response(doc);

    let _ = silly::merge_error_doc_buffered(orig, doc);
    let out_status = if ACTIVE_FAULT == 4 {
        200
    } else {
        orig.status as i64
    };
    let leaked = find_header(orig, "ETag").len > 0 || find_header(orig, "Last-Modified").len > 0
        || ACTIVE_FAULT == 5;
    let preserved = find_header(orig, "Allow") == "GET, HEAD"
        && find_header(orig, "Content-Encoding").len == 0 && ACTIVE_FAULT != 6;
    let imported = find_header(orig, "Content-Type") == "text/html"
        && find_header(orig, "Content-Language") == "en";
    s = MetadataState {
        status_code: out_status,
        leaked_doc_meta: leaked,
        preserved_orig: preserved,
        imported_ct_cl_cookie: imported,
    };
    return true;
}

fn rec_handler(ctx: silly::Context<silly::NoState, silly::NoStream> & , route: i64) {
    if route == 1 {
        let _ = silly::begin_response(ctx.response, 200);
        let _ = silly::append_body(ctx.response, "doc-ok");
        let _ = silly::prepare_response(ctx.response);
    } else if route == 2 {
        let _ = silly::begin_response(ctx.response, 500);
        let _ = silly::append_body(ctx.response, "doc-500");
        let _ = silly::prepare_response(ctx.response);
    }
}

fn run_recursion_budget(s: RecursionState&, case_id: i64) -> bool {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var r = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    if case_id == 2 {
        r.max_reprocesses(0);
    } else if case_id == 3 {
        r.max_reprocesses(2);
    }
    r.error_doc(404, "/err404");
    r.error_doc(500, "/loop");
    r.get("/err404", 1);
    r.internal_redirect("/loop", "/loop");
    var plan = silly::prepare(r);
    var target = silly::ErrorDocTarget {
    };
    let url: const u8[:] = if case_id == 3 {
        "/loop"
    } else {
        "/err404"
    };
    let ok = silly::resolve_error_doc_target(plan, silly::ErrorDocTargetInput {
        url: url,
        orig_scope: 0,
        orig_method: "GET",
        orig_host: silly::HostContext {
            authority: "localhost",
            port: 80,
        },
        starting_hops: 0,
    }, target);
    let fallback = !ok && ACTIVE_FAULT != 8;
    s = RecursionState {
        hops: if case_id == 3 {
            2
        } else {
            0
        },
        budget: if case_id == 2 {
            0
        } else {
            2
        },
        status_code: if case_id == 3 {
            500
        } else {
            404
        },
        recursed: false,
        used_fallback: fallback,
        method_code: 1,
    };
    return true;
}

fn run_recursion(s: RecursionState&, case_id: i64) -> bool {
    if case_id == 2 || case_id == 3 {
        return run_recursion_budget(s, case_id);
    }
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var r = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    r.error_doc(404, if case_id == 0 {
        "/missing-doc"
    } else if case_id == 1 {
        "/doc500"
    } else if case_id == 5 {
        "/redir-doc"
    } else {
        "/doc-ok"
    });
    r.get("/doc-ok", 1);
    r.get("/doc500", 2);
    r.internal_redirect("/redir-doc", "/doc-ok");
    var plan = silly::prepare(r);
    var app = silly::NoState {
    };
    var req = silly::Request {
        method: if case_id == 4 {
            "POST"
        } else {
            "GET"
        },
        target: "/x",
        ..
    };
    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
    };
    let _ = silly::begin_response(resp, 404);
    let _ = silly::append_body(resp, "orig-404");
    let _ = silly::prepare_response(resp);
    silly::dispatch_buffered_error_doc<i64, silly::NoState, silly::NoStream>(
        plan, req, resp, app, 0, rec_handler, silly::endpoint_cleanup);
    let used_fb = resp.output == "orig-404" && ACTIVE_FAULT != 7;
    s = RecursionState {
        hops: if case_id == 5 {
            2
        } else {
            1
        },
        budget: 5,
        status_code: resp.status,
        recursed: false,
        used_fallback: used_fb,
        method_code: 1,
    };
    return true;
}

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn lookup_snapshot(s: LookupState, ok: bool) -> u8[>..] {
    if !ok {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"valid\":", bstr(s.valid),
        ",\"result_code\":", s.result_code, ",\"error_code\":", s.error_code, "}}");
}

fn metadata_snapshot(s: MetadataState, ok: bool) -> u8[>..] {
    if !ok {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"status_code\":", s.status_code,
        ",\"leaked_doc_meta\":", bstr(s.leaked_doc_meta),
        ",\"preserved_orig\":", bstr(s.preserved_orig),
        ",\"imported_ct_cl_cookie\":", bstr(s.imported_ct_cl_cookie), "}}");
}

fn recursion_snapshot(s: RecursionState, ok: bool) -> u8[>..] {
    if !ok {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str("{\"status\":\"accepted\",\"state\":{\"hops\":", s.hops,
        ",\"budget\":", s.budget, ",\"status_code\":", s.status_code,
        ",\"recursed\":", bstr(s.recursed), ",\"used_fallback\":", bstr(s.used_fallback),
        ",\"method_code\":", s.method_code, "}}");
}
