import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import .subject;

struct NegativeControl {
    label: const u8[:],
    field: const u8[:],
    expected: const u8[:],
    replacement: const u8[:],
    name: const u8[:],
}

fn check_negative_control(bundle: i64, data: u8[:], ctrl: NegativeControl) {
    let spec = observations::ReplaySpec {
        machine: "UpstreamHeaders",
        contract: "proxy/upstream-headers/UpstreamHeaders",
        control_label: ctrl.label,
        control_field: ctrl.field,
        control_expected: ctrl.expected,
        control_replacement: ctrl.replacement,
        control_name: ctrl.name,
    };
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}

fn positive_cases(data: u8[>..]&, state: upstream_headers_subject::ProjectedState&) {
    let cases = [
        upstream_headers_subject::TraceCase {
            label: "cookie-case-and-unsetunless-incoming",
            host_mode: 1,
            auth_mode: 1,
            auto_decode: false,
            emit_via: true,
            has_cookie_unset: true,
            cookie_exhausted: false,
            has_unsetunless: true,
            targets_prohibited: false,
            targets_conn_token: false,
            targets_ae: false,
            mutates_via: true,
            empty_program: false,
        },
        upstream_headers_subject::TraceCase {
            label: "empty-cookie-dropped-override",
            host_mode: 2,
            auth_mode: 2,
            auto_decode: false,
            emit_via: false,
            has_cookie_unset: true,
            cookie_exhausted: true,
            has_unsetunless: true,
            targets_prohibited: false,
            targets_conn_token: false,
            targets_ae: false,
            mutates_via: false,
            empty_program: false,
        },
        upstream_headers_subject::TraceCase {
            label: "target-host-none-auth-fast-path",
            host_mode: 0,
            auth_mode: 0,
            auto_decode: true,
            emit_via: true,
            has_cookie_unset: false,
            cookie_exhausted: false,
            has_unsetunless: false,
            targets_prohibited: false,
            targets_conn_token: false,
            targets_ae: false,
            mutates_via: false,
            empty_program: true,
        },
    ];
    for tc in cases {
        upstream_headers_subject::trace_case(data, state, tc);
    }
}

fn rejection_cases(data: u8[>..]&, state: upstream_headers_subject::ProjectedState&) {
    let cases = [
        upstream_headers_subject::TraceCase {
            label: "prohibited-override-rejected",
            host_mode: 1,
            auth_mode: 1,
            auto_decode: true,
            emit_via: true,
            has_cookie_unset: false,
            cookie_exhausted: false,
            has_unsetunless: false,
            targets_prohibited: true,
            targets_conn_token: false,
            targets_ae: false,
            mutates_via: false,
            empty_program: false,
        },
        upstream_headers_subject::TraceCase {
            label: "conn-token-rule-rejected",
            host_mode: 1,
            auth_mode: 1,
            auto_decode: true,
            emit_via: true,
            has_cookie_unset: false,
            cookie_exhausted: false,
            has_unsetunless: false,
            targets_prohibited: false,
            targets_conn_token: true,
            targets_ae: false,
            mutates_via: false,
            empty_program: false,
        },
        upstream_headers_subject::TraceCase {
            label: "auto-ae-rule-rejected",
            host_mode: 1,
            auth_mode: 1,
            auto_decode: true,
            emit_via: true,
            has_cookie_unset: false,
            cookie_exhausted: false,
            has_unsetunless: false,
            targets_prohibited: false,
            targets_conn_token: false,
            targets_ae: true,
            mutates_via: false,
            empty_program: false,
        },
    ];
    for tc in cases {
        upstream_headers_subject::trace_case(data, state, tc);
    }
}

fn build_cases(data: u8[>..]&) {
    var state = upstream_headers_subject::ProjectedState {
        ..
    };
    data.append(str("init\t[]\t", upstream_headers_subject::json_state(state), "\n"));
    positive_cases(data, state);
    rejection_cases(data, state);
}

fn::main() {
    var data: u8[>..] = [];
    build_cases(data);
    let spec = observations::ReplaySpec {
        machine: "UpstreamHeaders",
        contract: "proxy/upstream-headers/UpstreamHeaders",
        control_label: "cookie-case-and-unsetunless-incoming",
        control_field: "cookie_case_exact",
        control_expected: "true",
        control_replacement: "false",
        control_name: "cookie_case_folded_mismatch",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows == 11);
    print("UpstreamHeaders production replay rows=", rows);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let controls = [
        NegativeControl {
            label: "empty-cookie-dropped-override",
            field: "empty_cookie_dropped",
            expected: "true",
            replacement: "false",
            name: "empty_cookie_header_retained",
        },
        NegativeControl {
            label: "cookie-case-and-unsetunless-incoming",
            field: "has_host_out",
            expected: "true",
            replacement: "false",
            name: "unsetunless_stripped_host",
        },
        NegativeControl {
            label: "cookie-case-and-unsetunless-incoming",
            field: "has_auth_out",
            expected: "true",
            replacement: "false",
            name: "unsetunless_stripped_auth",
        },
        NegativeControl {
            label: "prohibited-override-rejected",
            field: "override_accepted",
            expected: "false",
            replacement: "true",
            name: "prohibited_override_accepted",
        },
        NegativeControl {
            label: "conn-token-rule-rejected",
            field: "last_rejected",
            expected: "true",
            replacement: "false",
            name: "conn_nominated_hop_leaked",
        },
    ];
    for ctrl in controls {
        check_negative_control(bundle, data, ctrl);
    }
    print("UpstreamHeaders replay and 6 negative controls passed");
}
