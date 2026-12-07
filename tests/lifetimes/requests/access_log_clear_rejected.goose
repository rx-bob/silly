import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn::main() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.access_log("ignored");
    let plan = silly::prepare(router);
    router.access_logs.clear();
    assert(plan.access_log.declarations.len == 1);
}
