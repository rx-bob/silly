import observations from "../../observations";
import saul from "../../../../../saul.goose";

import std;

import.subject;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "IdleRetention",
        contract: "proxy/idle-retention/IdleRetention",
        control_label: "deadline-equality",
        control_field: "accepted",
        control_expected: "false",
        control_replacement: "true",
        control_name: "idle_retention_allowed_equal_deadline",
    };
    let data = idle_retention_subject::trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("idle retention production replay rows=", rows);
    assert(rows == 41);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let stale = observations::ReplaySpec {
        machine: spec.machine,
        contract: spec.contract,
        control_label: "stale-close",
        control_field: "state",
        control_expected: "2",
        control_replacement: "0",
        control_name: "idle_retention_closed_replacement_using_stale_ticket",
    };
    assert(observations::replay_observations(bundle, stale, data, true) > 0);
}
