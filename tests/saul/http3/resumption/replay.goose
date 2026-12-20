import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import .subject;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "Http3Resumption",
        contract: "http3/resumption/Http3Resumption",
        control_label: "unsafe-0rtt-post",
        control_field: "http_status",
        control_expected: "425",
        control_replacement: "200",
        control_name: "http3_resumption_unsafe_post_425",
    };
    let data = http3_resumption_subject::trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("http3 resumption production replay rows=", rows);
    assert(rows > 0);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}
