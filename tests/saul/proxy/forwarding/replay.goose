import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import.subject;

fn trace_forwarding_cases(data: u8[>..]&, state: forwarding_subject::ProjectedState&) {
    let cases = [
        forwarding_subject::TraceCase {
            label: "default-h1-ipv4",
            emit_via: true,
            emit_xff: true,
            preserve_xfp: false,
            proxy_protocol: false,
            tls: false,
            http_ver: 1,
            src_family: 4,
            dst_family: 4,
            has_in_xfp: true,
            peer_cached: false,
            local_cached: false,
        },
        forwarding_subject::TraceCase {
            label: "preserve-off-emit-off",
            emit_via: false,
            emit_xff: false,
            preserve_xfp: false,
            proxy_protocol: false,
            tls: false,
            http_ver: 1,
            src_family: 4,
            dst_family: 4,
            has_in_xfp: true,
            peer_cached: false,
            local_cached: false,
        },
        forwarding_subject::TraceCase {
            label: "preserve-on-h2-tls",
            emit_via: true,
            emit_xff: true,
            preserve_xfp: true,
            proxy_protocol: false,
            tls: true,
            http_ver: 2,
            src_family: 6,
            dst_family: 6,
            has_in_xfp: true,
            peer_cached: true,
            local_cached: false,
        },
    ];
    for tc in cases {
        forwarding_subject::trace_case(data, state, tc);
    }
}

fn trace_proxy_protocol_cases(data: u8[>..]&, state: forwarding_subject::ProjectedState&) {
    let cases = [
        forwarding_subject::TraceCase {
            label: "unix-peer-skip-xff",
            emit_via: true,
            emit_xff: true,
            preserve_xfp: false,
            proxy_protocol: true,
            tls: false,
            http_ver: 0,
            src_family: 1,
            dst_family: 1,
            has_in_xfp: false,
            peer_cached: false,
            local_cached: false,
        },
        forwarding_subject::TraceCase {
            label: "mismatched-family-pp",
            emit_via: true,
            emit_xff: true,
            preserve_xfp: false,
            proxy_protocol: true,
            tls: true,
            http_ver: 2,
            src_family: 4,
            dst_family: 6,
            has_in_xfp: false,
            peer_cached: false,
            local_cached: false,
        },
        forwarding_subject::TraceCase {
            label: "ipv4-pp-no-reuse",
            emit_via: true,
            emit_xff: true,
            preserve_xfp: false,
            proxy_protocol: true,
            tls: false,
            http_ver: 1,
            src_family: 4,
            dst_family: 4,
            has_in_xfp: false,
            peer_cached: true,
            local_cached: true,
        },
    ];
    for tc in cases {
        forwarding_subject::trace_case(data, state, tc);
    }
}

fn build_cases(data: u8[>..]&) {
    var state = forwarding_subject::ProjectedState {
        emit_via: true,
        emit_xff: true,
        preserve_xfp: false,
        proxy_protocol: false,
        ..
    };
    let init_state = forwarding_subject::json_state(state);
    data.append(str("init\t[]\t", init_state, "\n"));
    trace_forwarding_cases(data, state);
    trace_proxy_protocol_cases(data, state);
}

struct NegativeControl {
    label: const u8[:],
    field: const u8[:],
    expected: const u8[:],
    replacement: const u8[:],
    name: const u8[:],
}

fn check_negative_control(bundle: i64, data: u8[:], ctrl: NegativeControl) {
    let spec = observations::ReplaySpec {
        machine: "ForwardingMetadata",
        contract: "proxy/forwarding/ForwardingMetadata",
        control_label: ctrl.label,
        control_field: ctrl.field,
        control_expected: ctrl.expected,
        control_replacement: ctrl.replacement,
        control_name: ctrl.name,
    };
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}

fn::main() {
    var data: u8[>..] = [];
    build_cases(data);
    let spec = observations::ReplaySpec {
        machine: "ForwardingMetadata",
        contract: "proxy/forwarding/ForwardingMetadata",
        control_label: "preserve-off-emit-off",
        control_field: "xfp_out",
        control_expected: "0",
        control_replacement: "1",
        control_name: "spoofed_xfp_leaked_when_preserve_off",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows == 13);
    print("ForwardingMetadata production replay rows=", rows);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let controls = [
        NegativeControl {
            label: "ipv4-pp-no-reuse",
            field: "conn_reused",
            expected: "false",
            replacement: "true",
            name: "proxy_protocol_connection_reused_across_clients",
        },
        NegativeControl {
            label: "unix-peer-skip-xff",
            field: "xff_has_peer",
            expected: "false",
            replacement: "true",
            name: "unix_peer_injected_into_xff",
        },
        NegativeControl {
            label: "mismatched-family-pp",
            field: "pp_line_kind",
            expected: "3",
            replacement: "1",
            name: "mismatched_family_emitted_tcp4_instead_of_unknown",
        },
    ];
    for ctrl in controls {
        check_negative_control(bundle, data, ctrl);
    }
    print("ForwardingMetadata replay and 4 negative controls passed");
}
