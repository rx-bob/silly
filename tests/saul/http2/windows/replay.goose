import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import os;
import std;

import.subject;

let EXPECTED_OBSERVATIONS = 16;

fn::main() {
    let data = http2_windows_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "Http2Windows",
        contract: "http2/windows/Http2Windows",
        control_label: "first-offer",
        control_field: "connection_send",
        control_expected: "3",
        control_replacement: "4",
        control_name: "http2_windows_wrong_connection",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == EXPECTED_OBSERVATIONS);
    let control_rows = observations::replay_observations(bundle, spec, data, true);
    assert(count > control_rows);
    print("http2 windows production replay observations=", count, " negative controls=1");
}
