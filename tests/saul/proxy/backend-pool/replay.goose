import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import.lease_subject;
import.subject;

fn replay_selector() {
    let spec = observations::ReplaySpec {
        machine: "BackendPool",
        contract: "proxy/backend-pool/BackendPool",
        control_label: "tried-member",
        control_field: "selected",
        control_expected: "2",
        control_replacement: "1",
        control_name: "backend_pool_reselected_tried_member",
    };
    let data = backend_pool_subject::selector_trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows > 100);
    print("backend pool selector production replay rows=", rows);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let reuse = observations::ReplaySpec {
        machine: spec.machine,
        contract: spec.contract,
        control_label: "idle-bypass",
        control_field: "next_rr",
        control_expected: "1",
        control_replacement: "2",
        control_name: "backend_pool_advanced_round_robin_on_reuse",
    };
    assert(observations::replay_observations(bundle, reuse, data, true) > 0);
}

fn replay_leases() {
    let spec = observations::ReplaySpec {
        machine: "BackendPoolLease",
        contract: "proxy/backend-pool/BackendPool",
        control_label: "duplicate-grant",
        control_field: "grants0",
        control_expected: "1",
        control_replacement: "2",
        control_name: "backend_pool_redelivery_grant",
    };
    let data = backend_pool_subject::lease_trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    assert(rows == 23);
    print("backend pool lease production replay rows=", rows);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let leak = observations::ReplaySpec {
        machine: spec.machine,
        contract: spec.contract,
        control_label: "postgrant-failure",
        control_field: "lease_b",
        control_expected: "1",
        control_replacement: "2",
        control_name: "backend_pool_leaked_lease",
    };
    assert(observations::replay_observations(bundle, leak, data, true) > 0);
    let double_release = observations::ReplaySpec {
        machine: spec.machine,
        contract: spec.contract,
        control_label: "duplicate-terminal-release",
        control_field: "lease_b",
        control_expected: "1",
        control_replacement: "0",
        control_name: "backend_pool_double_release",
    };
    assert(observations::replay_observations(bundle, double_release, data, true) > 0);
}

extern fn silly_pool_failure_cases() -> i64;

fn::main() {
    let classified = silly_pool_failure_cases();
    print("backend pool provider classification cases=", classified);
    assert(classified == 15);
    backend_pool_subject::check_round_robin_weight_limit();
    backend_pool_subject::check_member_limit();
    replay_selector();
    replay_leases();
}
