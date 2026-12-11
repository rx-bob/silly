import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import.subject;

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
    forwarding_subject::trace_case(data, state, forwarding_subject::TraceCase {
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
        });
    forwarding_subject::trace_case(data, state, forwarding_subject::TraceCase {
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
        });
    forwarding_subject::trace_case(data, state, forwarding_subject::TraceCase {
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
        });
    forwarding_subject::trace_case(data, state, forwarding_subject::TraceCase {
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
        });
    forwarding_subject::trace_case(data, state, forwarding_subject::TraceCase {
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
        });
    forwarding_subject::trace_case(data, state, forwarding_subject::TraceCase {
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
        });
}

fn check_negative_control(bundle: i64, data: u8[:], label: const u8[:],
    field: const u8[:], expected: const u8[:], replacement: const u8[:], name: const u8[:]) {
    let spec = observations::ReplaySpec {
        machine: "ForwardingMetadata",
        contract: "proxy/forwarding/ForwardingMetadata",
        control_label: label,
        control_field: field,
        control_expected: expected,
        control_replacement: replacement,
        control_name: name,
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
    check_negative_control(bundle, data, "ipv4-pp-no-reuse", "conn_reused", "false", "true",
        "proxy_protocol_connection_reused_across_clients");
    check_negative_control(bundle, data, "unix-peer-skip-xff", "xff_has_peer", "false", "true",
        "unix_peer_injected_into_xff");
    check_negative_control(bundle, data, "mismatched-family-pp", "pp_line_kind", "3", "1",
        "mismatched_family_emitted_tcp4_instead_of_unknown");
    print("ForwardingMetadata replay and 4 negative controls passed");
}
