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
        machine: "LocationRewrite",
        contract: "proxy/location-rewrite/LocationRewrite",
        control_label: ctrl.label,
        control_field: ctrl.field,
        control_expected: ctrl.expected,
        control_replacement: ctrl.replacement,
        control_name: ctrl.name,
    };
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}

fn append_matching_cases(data: u8[>..]&, state: location_rewrite_subject::ProjectedState&) {
    let cases = [
        location_rewrite_subject::TraceCase {
            label: "relative-location-passthrough",
            mode: 0,
            preserve_host: false,
            has_location: true,
            is_relative: true,
            origin_match: false,
            port_match: false,
            boundary_ok: false,
            scheme_upgrade: false,
            failover_idx: 0,
            location_input: "/login?next=/app",
            upstream_url: "http://127.0.0.1:8080/v1",
            mount_prefix: "/app",
        },
        location_rewrite_subject::TraceCase {
            label: "default-port-match-and-mount-join",
            mode: 0,
            preserve_host: false,
            has_location: true,
            is_relative: false,
            origin_match: true,
            port_match: true,
            boundary_ok: true,
            scheme_upgrade: true,
            failover_idx: 0,
            location_input: "http://backend.internal:80/v1/auth?a=1#h",
            upstream_url: "http://backend.internal/v1",
            mount_prefix: "/app/",
        },
        location_rewrite_subject::TraceCase {
            label: "default-port-mismatch-untouched",
            mode: 0,
            preserve_host: false,
            has_location: true,
            is_relative: false,
            origin_match: true,
            port_match: false,
            boundary_ok: true,
            scheme_upgrade: false,
            failover_idx: 0,
            location_input: "http://backend.internal:8080/v1/auth",
            upstream_url: "http://backend.internal/v1",
            mount_prefix: "/app",
        },
        location_rewrite_subject::TraceCase {
            label: "prefix-boundary-v10-untouched",
            mode: 0,
            preserve_host: false,
            has_location: true,
            is_relative: false,
            origin_match: true,
            port_match: true,
            boundary_ok: false,
            scheme_upgrade: false,
            failover_idx: 0,
            location_input: "http://127.0.0.1:8080/v10/items",
            upstream_url: "http://127.0.0.1:8080/v1",
            mount_prefix: "/app",
        },
    ];
    for tc in cases {
        location_rewrite_subject::trace_case(data, state, tc);
    }
}

fn append_mode_cases(data: u8[>..]&, state: location_rewrite_subject::ProjectedState&) {
    let cases = [
        location_rewrite_subject::TraceCase {
            label: "unrelated-origin-untouched",
            mode: 0,
            preserve_host: false,
            has_location: true,
            is_relative: false,
            origin_match: false,
            port_match: true,
            boundary_ok: true,
            scheme_upgrade: false,
            failover_idx: 0,
            location_input: "http://other.example:8080/v1/x",
            upstream_url: "http://127.0.0.1:8080/v1",
            mount_prefix: "/app",
        },
        location_rewrite_subject::TraceCase {
            label: "preserve-host-scheme-upgrade-and-failover",
            mode: 1,
            preserve_host: true,
            has_location: true,
            is_relative: false,
            origin_match: true,
            port_match: true,
            boundary_ok: true,
            scheme_upgrade: true,
            failover_idx: 1,
            location_input: "http://public.example.com/v2/next",
            upstream_url: "http://127.0.0.1:8082/v2",
            mount_prefix: "/legacy",
        },
        location_rewrite_subject::TraceCase {
            label: "disabled-mode-identity",
            mode: 2,
            preserve_host: false,
            has_location: true,
            is_relative: false,
            origin_match: true,
            port_match: true,
            boundary_ok: true,
            scheme_upgrade: false,
            failover_idx: 0,
            location_input: "http://127.0.0.1:8080/v1/auth",
            upstream_url: "http://127.0.0.1:8080/v1",
            mount_prefix: "/app",
        },
        location_rewrite_subject::TraceCase {
            label: "fast-path-no-location",
            mode: 0,
            preserve_host: false,
            has_location: false,
            is_relative: false,
            origin_match: false,
            port_match: false,
            boundary_ok: false,
            scheme_upgrade: false,
            failover_idx: 0,
            location_input: "",
            upstream_url: "http://127.0.0.1:8080/v1",
            mount_prefix: "/app",
        },
    ];
    for tc in cases {
        location_rewrite_subject::trace_case(data, state, tc);
    }
}

fn build_cases(data: u8[>..]&) {
    var state = location_rewrite_subject::ProjectedState {
        ..
    };
    data.append(str("init\t[]\t", location_rewrite_subject::json_state(state), "\n"));
    append_matching_cases(data, state);
    append_mode_cases(data, state);
}

fn::main() {
    var data: u8[>..] = [];
    build_cases(data);
    let spec = observations::ReplaySpec {
        machine: "LocationRewrite",
        contract: "proxy/location-rewrite/LocationRewrite",
        control_label: "relative-location-passthrough",
        control_field: "rewritten",
        control_expected: "false",
        control_replacement: "true",
        control_name: "relative_location_rewritten",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows == 9);
    print("LocationRewrite production replay rows=", rows);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let controls = [
        NegativeControl {
            label: "default-port-mismatch-untouched",
            field: "rewritten",
            expected: "false",
            replacement: "true",
            name: "default_port_mismatch_ignored",
        },
        NegativeControl {
            label: "prefix-boundary-v10-untouched",
            field: "rewritten",
            expected: "false",
            replacement: "true",
            name: "prefix_boundary_v10_rewritten",
        },
        NegativeControl {
            label: "default-port-match-and-mount-join",
            field: "no_double_slash",
            expected: "true",
            replacement: "false",
            name: "double_slash_on_mount_join",
        },
        NegativeControl {
            label: "unrelated-origin-untouched",
            field: "rewritten",
            expected: "false",
            replacement: "true",
            name: "unrelated_origin_rewritten",
        },
        NegativeControl {
            label: "preserve-host-scheme-upgrade-and-failover",
            field: "failover_member",
            expected: "1",
            replacement: "0",
            name: "failover_used_stale_member",
        },
        NegativeControl {
            label: "disabled-mode-identity",
            field: "rewritten",
            expected: "false",
            replacement: "true",
            name: "disabled_mode_rewritten",
        },
    ];
    for ctrl in controls {
        check_negative_control(bundle, data, ctrl);
    }
    print("LocationRewrite replay and 7 negative controls passed");
}
