import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import.subject;

fn::main() {
    let cases = [
        listener_subject::Case {
            rows: [1, 2, 1, 3, 2, 4, 3, 4],
            name: "handoff",
            ..
        },
        listener_subject::Case {
            rows: [2, 3, 2],
            check: true,
            name: "validator",
            ..
        },
        listener_subject::Case {
            rows: [1, 2, 3, 4, 5],
            ..
        },
        listener_subject::Case {
        },
        listener_subject::Case {
            rows: [2, 1],
            fail: 1,
            ..
        },
        listener_subject::Case {
            rows: [1, 4, 2],
            fail: 3,
            cleanup_error: true,
            ..
        },
    ];
    var data: u8[>..] = [];
    for spec in cases {
        listener_subject::trace(data, spec);
    }
    let spec = observations::ReplaySpec {
        machine: "ListenerActivation",
        contract: "transport/listener-activation/ListenerActivation",
        control_label: "handoff",
        control_field: "published",
        control_expected: "4",
        control_replacement: "3",
        control_name: "partial_publication_mismatch",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == 45);
    assert(observations::replay_observations(bundle, spec, data, true) == 14);
    print("ListenerActivation production replay passed ", count, " rows");
}
