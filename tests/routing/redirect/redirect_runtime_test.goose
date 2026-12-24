import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn dispatch_test(ctx: silly::Context<silly::NoState, silly::NoStream> & , action: i64) {
    if action == 1 {
        silly::text(ctx, 200, "ok-target");
    } else if action == 2 {
        let _ = silly::trigger_internal_redirect(ctx, "/target/from-fallthrough", 302);
    }
}

fn check_fallthrough_dispatch(plan: silly::RoutePlan<i64>&) {
    var fields2: silly::HeaderField[>..] = [];
    var hbytes2: u8[>..] = [];
    var out2: u8[>..] = [];
    var resp2 = silly::Response {
        header_fields: fields2,
        header_bytes: hbytes2,
        output: out2,
        ..
    };
    var app = silly::NoState {
    };
    var info_state = silly::InformationalOutput {
    };
    var offer = silly::InformationalOffer {
        state: info_state,
        bytes: silly::EMPTY_INFORMATIONAL_STORAGE,
        informational_active: false,
    };
    var req2 = silly::Request {
        method: "POST",
        target: "/fall",
        ..
    };
    var ctx2 = silly::Context<silly::NoState, silly::NoStream> {
        request: req2,
        response: resp2,
        app: app,
        informational_output: offer,
        ..
    };
    silly::dispatch_route(plan, ctx2, dispatch_test);
    assert(resp2.status == 200);
    assert(out2 == "ok-target");
}

fn test_external_and_internal_dispatch() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    router.redirect("/ext", "https://example.com/new/", silly::RedirectOptions {
        status: 301,
        internal: false,
    });
    router.internal_redirect("/int", "/target", 302);
    router.get("/target/hello", 1);
    router.get("/target/from-fallthrough", 1);
    router.post("/fall", 2);
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
        ..
    };
    var app = silly::NoState {
    };
    var req = silly::Request {
        method: "GET",
        target: "/ext/a/b?q=1",
        ..
    };
    var ctx = silly::Context<silly::NoState, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
        ..
    };
    silly::dispatch_route(plan, ctx, dispatch_test);
    assert(resp.status == 301);
    check_fallthrough_dispatch(plan);
}

fn main() {
    test_external_and_internal_dispatch();
    print("redirect runtime tests passed\n");
}
