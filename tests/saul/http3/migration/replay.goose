import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import std;

import .subject;

let EXPECTED_MIGRATION_OBS = 15;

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

fn run_migration_specs(data: u8[:]) {
    let specs = [
        observations::ReplaySpec {
            machine: "Http3Migration",
            contract: "http3/migration/Http3Migration",
            control_label: "start_probe",
            control_field: "active_path",
            control_expected: "1",
            control_replacement: "2",
            control_name: "switch_path_before_validation",
        },
        observations::ReplaySpec {
            machine: "Http3Migration",
            contract: "http3/migration/Http3Migration",
            control_label: "disabled_recv",
            control_field: "last_action",
            control_expected: "3",
            control_replacement: "1",
            control_name: "allow_migration_when_disabled",
        },
        observations::ReplaySpec {
            machine: "Http3Migration",
            contract: "http3/migration/Http3Migration",
            control_label: "probe_sent",
            control_field: "probe_bytes_sent",
            control_expected: "300",
            control_replacement: "1000",
            control_name: "exceed_probe_amp_limit",
        },
        observations::ReplaySpec {
            machine: "Http3Migration",
            contract: "http3/migration/Http3Migration",
            control_label: "validation_fail",
            control_field: "active_path",
            control_expected: "1",
            control_replacement: "2",
            control_name: "corrupt_fallback_on_validation_fail",
        },
        observations::ReplaySpec {
            machine: "Http3Migration",
            contract: "http3/migration/Http3Migration",
            control_label: "pkt_1rtt_3",
            control_field: "update_pending",
            control_expected: "true",
            control_replacement: "false",
            control_name: "double_initiate_unconfirmed_key_update",
        },
    ];
    run_specs(data, specs, EXPECTED_MIGRATION_OBS);
}

fn main() {
    let data = http3_migration_subject::generate_observations();
    run_migration_specs(data);
}
