import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import os;
import std;

import.subject;

let EXPECTED_OBSERVATIONS = 14;

fn::main() {
    let data = http2_streams_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "Http2Streams",
        contract: "http2/streams/Http2Streams",
        control_label: "first-open",
        control_field: "owner_active",
        control_expected: "1",
        control_replacement: "2",
        control_name: "http2_streams_wrong_active",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == EXPECTED_OBSERVATIONS);
    let control_rows = observations::replay_observations(bundle, spec, data, true);
    assert(count > control_rows);
    print("http2 streams production replay observations=", count, " negative controls=1");
}
