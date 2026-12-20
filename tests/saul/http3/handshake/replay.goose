import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";
import quic from "../../../../packages/quic";

import std;

import .subject;

let EXPECTED_OBSERVATIONS = 25;

fn run_specs(data: u8[:], specs: const observations::ReplaySpec[:]) {
    for spec in specs {
        let bundle = observations::open_bundle(spec);
        defer saul::bundle_free(bundle);
        let count = observations::replay_observations(bundle, spec, data, false);
        assert(count == EXPECTED_OBSERVATIONS);
        let control_rows = observations::replay_observations(bundle, spec, data, true);
        assert(count > control_rows);
    }
}

fn run_retry_specs(data: u8[:]) {
    let retry_specs = [
        observations::ReplaySpec {
            machine: "Http3Handshake",
            contract: "http3/handshake/Http3Handshake",
            control_label: "recv_initial_no_token",
            control_field: "conn_slot_allocated",
            control_expected: "false",
            control_replacement: "true",
            control_name: "retry_allocates_slot",
        },
        observations::ReplaySpec {
            machine: "Http3Handshake",
            contract: "http3/handshake/Http3Handshake",
            control_label: "verify_retry_token",
            control_field: "token_accepted",
            control_expected: "false",
            control_replacement: "true",
            control_name: "accept_wrong_ip_token",
        },
        observations::ReplaySpec {
            machine: "Http3Handshake",
            contract: "http3/handshake/Http3Handshake",
            control_label: "verify_retry_token",
            control_field: "token_rejected",
            control_expected: "true",
            control_replacement: "false",
            control_name: "accept_expired_token",
        },
        observations::ReplaySpec {
            machine: "Http3Handshake",
            contract: "http3/handshake/Http3Handshake",
            control_label: "recv_initial_retry_off",
            control_field: "retry_sent",
            control_expected: "false",
            control_replacement: "true",
            control_name: "retry_off_sends_retry",
        },
    ];
    run_specs(data, retry_specs);
}

fn run_bound_specs(data: u8[:]) {
    let bound_specs = [
        observations::ReplaySpec {
            machine: "Http3Handshake",
            contract: "http3/handshake/Http3Handshake",
            control_label: "send_unvalidated_bytes",
            control_field: "amp_blocked",
            control_expected: "true",
            control_replacement: "false",
            control_name: "exceed_amplification_limit",
        },
        observations::ReplaySpec {
            machine: "Http3Handshake",
            contract: "http3/handshake/Http3Handshake",
            control_label: "recv_handshake_initial_pkt",
            control_field: "last_action_ok",
            control_expected: "true",
            control_replacement: "false",
            control_name: "ignore_initial_packet_cap",
        },
        observations::ReplaySpec {
            machine: "Http3Handshake",
            contract: "http3/handshake/Http3Handshake",
            control_label: "check_handshake_deadline",
            control_field: "handshake_expired",
            control_expected: "true",
            control_replacement: "false",
            control_name: "ignore_handshake_timeout",
        },
        observations::ReplaySpec {
            machine: "Http3Handshake",
            contract: "http3/handshake/Http3Handshake",
            control_label: "admit_handshake_slot",
            control_field: "last_action_ok",
            control_expected: "true",
            control_replacement: "false",
            control_name: "exceed_handshake_slot_budget",
        },
    ];
    run_specs(data, bound_specs);
}

fn::main() {
    let data = http3_handshake_subject::trace();
    run_retry_specs(data);
    run_bound_specs(data);
    print("http3 handshake replay observations=", EXPECTED_OBSERVATIONS, " negative controls=8");
}
