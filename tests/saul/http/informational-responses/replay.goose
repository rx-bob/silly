import quill from "../../../../vendors/quill";

import silly from "../../../..";
import hpack from "../../../../src/http2/hpack";

import observations from "../../observations";
import saul from "../../../../../saul.goose";
import.subject;

fn main() {
    let data = informational_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "InformationalResponses",
        contract: "http/informational-responses/InformationalResponses",
        control_label: "h1-interim-partial",
        control_field: "final_committed",
        control_expected: "false",
        control_replacement: "true",
        control_name: "informational_premature_final_commit",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows == 125);
    print("informational responses production replay rows=", rows);
    let rejected = observations::replay_observations(bundle, spec, data, true);
    assert(rejected == 6);
}
