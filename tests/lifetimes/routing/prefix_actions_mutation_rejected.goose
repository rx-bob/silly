namespace prefix_actions_mutation_rejected;

import quill from "../../../vendors/quill";
import silly from "../../..";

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
    router.prefix("/retained", [1, 2]);
    let plan = silly::prepare(router);
    plan.prefix_actions[0] = 7;
    print(plan.prefix_actions[0]);
}
