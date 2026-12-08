import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import.subject;

fn main() {
    let data = response_trailer_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "ResponseTrailers",
        contract: "http/response-trailers/ResponseTrailers",
        control_label: "h1-partial",
        control_field: "delivered",
        control_expected: "false",
        control_replacement: "true",
        control_name: "response_trailers_premature_delivery",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows == 31);
    print("response trailers production replay rows=", rows);
    let rejected = observations::replay_observations(bundle, spec, data, true);
    assert(rejected == 3);
}
