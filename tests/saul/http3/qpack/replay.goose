import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import std;

import .subject;

let EXPECTED_QPACK_OBS = 9;

fn run_specs(data: u8[:], specs: const observations::ReplaySpec[:], expected: i64) {
    for spec in specs {
        let bundle = observations::open_bundle(spec);
        defer saul::bundle_free(bundle);
        let count = observations::replay_observations(bundle, spec, data, false);
        assert(count == expected);
        let control_rows = observations::replay_observations(bundle, spec, data, true);
        assert(count > control_rows);
    }
}

fn main() {
    let data = http3_qpack_subject::build_observations();
    let specs = [
        observations::ReplaySpec {
            machine: "Http3Qpack",
            contract: "http3/qpack/Http3Qpack",
            control_label: "set_capacity_over",
            control_field: "last_error",
            control_expected: "513",
            control_replacement: "0",
            control_name: "capacity_exceeds_max_accepted",
        },
        observations::ReplaySpec {
            machine: "Http3Qpack",
            contract: "http3/qpack/Http3Qpack",
            control_label: "decode_section_overflow",
            control_field: "last_error",
            control_expected: "512",
            control_replacement: "0",
            control_name: "blocked_stream_exceeds_limit_allowed",
        },
        observations::ReplaySpec {
            machine: "Http3Qpack",
            contract: "http3/qpack/Http3Qpack",
            control_label: "decode_section_blocked",
            control_field: "last_decoded",
            control_expected: "false",
            control_replacement: "true",
            control_name: "blocked_stream_decodes_before_insert",
        },
        observations::ReplaySpec {
            machine: "Http3Qpack",
            contract: "http3/qpack/Http3Qpack",
            control_label: "insert_entry",
            control_field: "last_evicted",
            control_expected: "false",
            control_replacement: "true",
            control_name: "encoder_evicts_unacked_entry",
        },
        observations::ReplaySpec {
            machine: "Http3Qpack",
            contract: "http3/qpack/Http3Qpack",
            control_label: "ack_section_invalid",
            control_field: "last_error",
            control_expected: "514",
            control_replacement: "0",
            control_name: "invalid_decoder_ack_accepted",
        },
        observations::ReplaySpec {
            machine: "Http3Qpack",
            contract: "http3/qpack/Http3Qpack",
            control_label: "cancel_stream",
            control_field: "blocked_streams",
            control_expected: "1",
            control_replacement: "2",
            control_name: "cancel_leaks_blocked_slot",
        },
    ];
    run_specs(data, specs, EXPECTED_QPACK_OBS);
}
