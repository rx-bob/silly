import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import.subject;

fn main() {
    let data = response_header_rewrite_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "ResponseHeaderRewrite",
        contract: "http/response-header-rewrite/ResponseHeaderRewrite",
        control_label: "add-order",
        control_field: "vector",
        control_expected: "41525",
        control_replacement: "45125",
        control_name: "header_rewrite_wrong_order",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows == 67);
    print("response header rewrite production replay rows=", rows);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let presence = observations::ReplaySpec {
        machine: spec.machine,
        contract: spec.contract,
        control_label: "empty-present",
        control_field: "vector",
        control_expected: "312",
        control_replacement: "512",
        control_name: "header_rewrite_empty_not_present",
    };
    assert(observations::replay_observations(bundle, presence, data, true) > 0);
    let retention = observations::ReplaySpec {
        machine: spec.machine,
        contract: spec.contract,
        control_label: "protected-retain",
        control_field: "vector",
        control_expected: "2",
        control_replacement: "0",
        control_name: "header_rewrite_lost_protected_field",
    };
    assert(observations::replay_observations(bundle, retention, data, true) > 0);
    let scope_spec = observations::ReplaySpec {
        machine: "ResponseHeaderRewriteScopes",
        contract: spec.contract,
        control_label: "",
        control_field: "",
        control_expected: "",
        control_replacement: "",
        control_name: "",
    };
    let scope_bundle = observations::open_bundle(scope_spec);
    defer saul::bundle_free(scope_bundle);
    let scope_rows = observations::replay_observations(scope_bundle, scope_spec,
        response_header_rewrite_subject::scope_trace(), false);
    assert(scope_rows == 7);
    print("response header rewrite scope replay rows=", scope_rows);
}
