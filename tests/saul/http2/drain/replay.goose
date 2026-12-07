namespace http2_drain_replay;

import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import os;
import std;

import.subject;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "Http2Drain",
        contract: "http2/drain/Http2Drain",
        control_label: "final-commit",
        control_field: "last_advertised",
        control_expected: "5",
        control_replacement: "7",
        control_name: "http2_drain_mutated_cutoff",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let data = http2_drain_subject::trace();
    assert(observations::replay_observations(bundle, spec, data, false) == 8);
    assert(observations::replay_observations(bundle, spec, data, true) < 8);
    print("http2 drain production replay rows=8 negative controls=1");
}
