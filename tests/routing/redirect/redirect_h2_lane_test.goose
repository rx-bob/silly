import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn test_h2_and_lane_redirect_resolution() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
    };
    router.max_reprocesses(4);
    router.internal_redirect("/v1", "/v2", 307);
    router.post("/v2/submit", 7, silly::RouteOptions {
        execution: silly::ExecutionClass.Lane {
            index: 0,
        },
        ..
    });
    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    var resolved = silly::RedirectResolved {
    };
    let parsed = silly::ParsedHead {
        method: "POST",
        target: "/v1/submit?k=v",
        ..
    };
    let eff = silly::resolve_h1_dispatch_head(plan, 0, true, parsed, resolved);
    assert(resolved.status == silly::RedirectStatus.Internal);
    assert(eff.method == "POST");
    assert(eff.target == "/v2/submit?k=v");
    assert(resolved.route_id >= 0);
}

fn main() {
    test_h2_and_lane_redirect_resolution();
    print("redirect h2 lane tests passed\n");
}
