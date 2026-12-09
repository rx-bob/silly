import hpack from "../../../../src/http2/hpack";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import.frozen;
import.subject;

fn main() {
    let data = str(response_identity_subject::trace(), response_identity_subject::frozen_trace());
    let spec = observations::ReplaySpec {
        machine: "ResponseIdentity",
        contract: "http/response-identity/ResponseIdentity",
        control_label: "preserve-upstream",
        control_field: "server_output",
        control_expected: "2",
        control_replacement: "0",
        control_name: "response_identity_wrong_preserve_source",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows == 443);
    print("response identity production replay rows=", rows);
    let rejected_preserve = observations::replay_observations(bundle, spec, data, true);
    assert(rejected_preserve > 0);

    let frozen_spec = observations::ReplaySpec {
        machine: "ResponseIdentity",
        contract: "http/response-identity/ResponseIdentity",
        control_label: "frozen-old-head",
        control_field: "frozen_date",
        control_expected: "100",
        control_replacement: "101",
        control_name: "response_identity_changed_frozen_date",
    };
    let rejected_frozen = observations::replay_observations(bundle, frozen_spec, data, true);
    assert(rejected_frozen > 0);
}
