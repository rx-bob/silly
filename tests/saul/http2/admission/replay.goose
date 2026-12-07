import hpack from "../../../../src/http2/hpack";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import os;
import std;

import.delay_subject;
import.subject;

let EXPECTED_OBSERVATIONS = 7;

fn::main() {
    let data = http2_admission_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "Http2Admission",
        contract: "http2/admission/Http2Admission",
        control_label: "first",
        control_field: "running",
        control_expected: "1",
        control_replacement: "2",
        control_name: "http2_admission_leaked_running_permit",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == EXPECTED_OBSERVATIONS);
    let control_rows = observations::replay_observations(bundle, spec, data, true);
    assert(count > control_rows);
    print("http2 admission production replay observations=", count, " negative controls=1");
    let owner_spec = observations::ReplaySpec {
        machine: "Http2OwnerAdmission",
        contract: "http2/admission/Http2Admission",
        control_label: "other",
        control_field: "second_active",
        control_expected: "1",
        control_replacement: "0",
        control_name: "http2_admission_wrong_owner",
    };
    let owner_bundle = observations::open_bundle(owner_spec);
    defer saul::bundle_free(owner_bundle);
    let owner_data = http2_admission_subject::owner_trace();
    assert(observations::replay_observations(owner_bundle, owner_spec, owner_data, false) == 9);
    assert(observations::replay_observations(owner_bundle, owner_spec, owner_data, true) < 9);
    print("http2 owner admission production replay observations=9 negative controls=1");
    let pending_spec = observations::ReplaySpec {
        machine: "Http2PendingAdmission",
        contract: "http2/admission/Http2Admission",
        control_label: "queue-regular",
        control_field: "selected",
        control_expected: "2",
        control_replacement: "1",
        control_name: "http2_pending_wrong_eligibility",
    };
    let pending_bundle = observations::open_bundle(pending_spec);
    defer saul::bundle_free(pending_bundle);
    let pending_data = http2_admission_subject::pending_trace();
    assert(observations::replay_observations(pending_bundle, pending_spec, pending_data, false) == 7);
    assert(observations::replay_observations(pending_bundle, pending_spec, pending_data, true) < 7);
    print("http2 pending admission production replay observations=7 negative controls=1");

    let production_spec = observations::ReplaySpec {
        machine: "Http2ProductionAdmission",
        contract: "http2/admission/Http2Admission",
        control_label: "reuse-other",
        control_field: "stale_safe",
        control_expected: "true",
        control_replacement: "false",
        control_name: "http2_admission_stale_generation_mutation",
    };
    let production_bundle = observations::open_bundle(production_spec);
    defer saul::bundle_free(production_bundle);
    let production_data = http2_admission_subject::production_trace();
    assert(observations::replay_observations(production_bundle, production_spec,
        production_data, false) == 9);
    assert(observations::replay_observations(production_bundle, production_spec,
        production_data, true) < 9);
    print("http2 production admission dispatches=4 pending_handler=1 rows=9 negative controls=1");
    replay_delay();
}

fn replay_delay() {
    let spec = observations::ReplaySpec {
        machine: "Http2DelayAdmission",
        contract: "http2/admission/Http2Admission",
        control_label: "early",
        control_field: "active",
        control_expected: "true",
        control_replacement: "false",
        control_name: "http2_delay_early_wake",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let data = http2_delay_subject::trace();
    assert(observations::replay_observations(bundle, spec, data, false) == 9);
    assert(observations::replay_observations(bundle, spec, data, true) < 9);
    print("http2 delay admission rows=9 negative controls=1");
}
