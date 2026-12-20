import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import std;

import .subject;

let EXPECTED_PRIORITY_OBS = 13;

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

fn run_priority_specs(data: u8[:]) {
    let specs = [
        observations::ReplaySpec {
            machine: "Http3Priority",
            contract: "http3/priority/Http3Priority",
            control_label: "pick_next",
            control_field: "picked",
            control_expected: "4",
            control_replacement: "0",
            control_name: "lower_urgency_preempts_higher",
        },
        observations::ReplaySpec {
            machine: "Http3Priority",
            contract: "http3/priority/Http3Priority",
            control_label: "on_written",
            control_field: "picked",
            control_expected: "0",
            control_replacement: "4",
            control_name: "non_incremental_interleaves_fifo",
        },
        observations::ReplaySpec {
            machine: "Http3Priority",
            contract: "http3/priority/Http3Priority",
            control_label: "on_written_inc",
            control_field: "picked",
            control_expected: "4",
            control_replacement: "0",
            control_name: "incremental_starves_sibling",
        },
        observations::ReplaySpec {
            machine: "Http3Priority",
            contract: "http3/priority/Http3Priority",
            control_label: "update_priority",
            control_field: "picked",
            control_expected: "0",
            control_replacement: "4",
            control_name: "priority_update_ignored_mid_stream",
        },
        observations::ReplaySpec {
            machine: "Http3Priority",
            contract: "http3/priority/Http3Priority",
            control_label: "enqueue_s8",
            control_field: "s8_urgency",
            control_expected: "1",
            control_replacement: "3",
            control_name: "pre_headers_update_dropped",
        },
        observations::ReplaySpec {
            machine: "Http3Priority",
            contract: "http3/priority/Http3Priority",
            control_label: "decode_priority_update",
            control_field: "last_error",
            control_expected: "264",
            control_replacement: "0",
            control_name: "invalid_priority_update_id_accepted",
        },
    ];
    run_specs(data, specs, EXPECTED_PRIORITY_OBS);
}

fn main() {
    let data = http3_priority_subject::generate_observations();
    run_priority_specs(data);
}
