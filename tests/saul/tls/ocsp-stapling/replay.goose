import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import std;

import.subject;

fn::main() {
    var data: u8[>..] = [];
    stapling_subject::trace(data, true);
    stapling_subject::trace(data, false);
    let spec = observations::ReplaySpec {
        machine: "OcspStapling",
        contract: "tls/ocsp-stapling/OcspStapling",
        control_label: "expired",
        control_field: "deliverable",
        control_expected: "false",
        control_replacement: "true",
        control_name: "expiry_boundary",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    assert(count == 28);
    print("OcspStapling production replay passed ", count, " observations");
}
