import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import std;

import .subject;

let EXPECTED_ADMISSION_OBS = 9;
let EXPECTED_DRAIN_OBS = 6;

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

fn run_admission_specs(data: u8[:]) {
    let specs = [
        observations::ReplaySpec {
            machine: "Http3Admission",
            contract: "http3/admission/Http3Admission",
            control_label: "acquire",
            control_field: "accepted",
            control_expected: "false",
            control_replacement: "true",
            control_name: "double_acquire_leaks_permit",
        },
        observations::ReplaySpec {
            machine: "Http3Admission",
            contract: "http3/admission/Http3Admission",
            control_label: "select_next",
            control_field: "selected",
            control_expected: "0",
            control_replacement: "1",
            control_name: "streaming_blocks_regular_bypass",
        },
        observations::ReplaySpec {
            machine: "Http3Admission",
            contract: "http3/admission/Http3Admission",
            control_label: "recv_pending",
            control_field: "stream_credit",
            control_expected: "0",
            control_replacement: "4",
            control_name: "credit_extended_while_pending",
        },
        observations::ReplaySpec {
            machine: "Http3Admission",
            contract: "http3/admission/Http3Admission",
            control_label: "reset_stream",
            control_field: "stream_credit",
            control_expected: "0",
            control_replacement: "4",
            control_name: "reset_extends_dead_stream_credit",
        },
        observations::ReplaySpec {
            machine: "Http3Admission",
            contract: "http3/admission/Http3Admission",
            control_label: "reset_stream",
            control_field: "conn_credit",
            control_expected: "4",
            control_replacement: "0",
            control_name: "reset_drops_conn_credit_refund",
        },
        observations::ReplaySpec {
            machine: "Http3Admission",
            contract: "http3/admission/Http3Admission",
            control_label: "saturate_quic",
            control_field: "tcp_capacity",
            control_expected: "64",
            control_replacement: "32",
            control_name: "quic_reduces_tcp_capacity",
        },
    ];
    run_specs(data, specs, EXPECTED_ADMISSION_OBS);
}

fn run_drain_specs(data: u8[:]) {
    let specs = [
        observations::ReplaySpec {
            machine: "Http3GracefulDrain",
            contract: "http3/admission/Http3Admission",
            control_label: "admit_stream",
            control_field: "last_admitted",
            control_expected: "false",
            control_replacement: "true",
            control_name: "admit_stream_past_goaway_cutoff",
        },
        observations::ReplaySpec {
            machine: "Http3GracefulDrain",
            contract: "http3/admission/Http3Admission",
            control_label: "tick",
            control_field: "closed",
            control_expected: "true",
            control_replacement: "false",
            control_name: "zero_timeout_forces_drain_close",
        },
    ];
    run_specs(data, specs, EXPECTED_DRAIN_OBS);
}

fn::main() {
    let adm_data = http3_admission_subject::trace_admission();
    run_admission_specs(adm_data);
    let drain_data = http3_admission_subject::trace_drain();
    run_drain_specs(drain_data);
    print(
        "http3 admission replay observations=",
        EXPECTED_ADMISSION_OBS + EXPECTED_DRAIN_OBS,
        " negative controls=8",
    );
}
