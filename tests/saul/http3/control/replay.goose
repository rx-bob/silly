import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import os;
import std;

import .subject;

let EXPECTED_OBSERVATIONS = 12;

fn::main() {
    let data = http3_control_subject::trace();
    let specs = [
        observations::ReplaySpec {
            machine: "Http3Control",
            contract: "http3/control/Http3Control",
            control_label: "recv_frame_before_settings",
            control_field: "missing_settings_rejected",
            control_expected: "true",
            control_replacement: "false",
            control_name: "accept_frame_before_settings",
        },
        observations::ReplaySpec {
            machine: "Http3Control",
            contract: "http3/control/Http3Control",
            control_label: "recv_duplicate_control_stream",
            control_field: "duplicate_control_stream_rejected",
            control_expected: "true",
            control_replacement: "false",
            control_name: "allow_duplicate_control_stream",
        },
        observations::ReplaySpec {
            machine: "Http3Control",
            contract: "http3/control/Http3Control",
            control_label: "recv_h2_setting",
            control_field: "h2_setting_rejected",
            control_expected: "true",
            control_replacement: "false",
            control_name: "allow_h2_setting_id",
        },
        observations::ReplaySpec {
            machine: "Http3Control",
            contract: "http3/control/Http3Control",
            control_label: "recv_qpack_dynamic_ref",
            control_field: "qpack_dynamic_rejected",
            control_expected: "true",
            control_replacement: "false",
            control_name: "allow_dynamic_qpack_ref",
        },
        observations::ReplaySpec {
            machine: "Http3Control",
            contract: "http3/control/Http3Control",
            control_label: "recv_field_section",
            control_field: "field_section_ok",
            control_expected: "false",
            control_replacement: "true",
            control_name: "ignore_field_section_limit",
        },
    ];
    for spec in specs {
        let bundle = observations::open_bundle(spec);
        defer saul::bundle_free(bundle);
        let count = observations::replay_observations(bundle, spec, data, false);
        assert(count == EXPECTED_OBSERVATIONS);
        let control_rows = observations::replay_observations(bundle, spec, data, true);
        assert(count > control_rows);
    }
    print("http3 control replay observations=", EXPECTED_OBSERVATIONS, " negative controls=5");
}
