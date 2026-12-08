import cli from "../../../../cmd/silly-server";
import observations from "../../observations";
import saul from "../../../../../saul.goose";

import std;

import subject;

fn::main() {
    var data: u8[>..] = [];
    for previous in[0, 1] {
        for revision in[1, 2] {
            for version in[0, 1, 2] {
                for flags in 256 {
                    acme_subject::trace(data, acme_subject::Scenario {
                            previous: previous,
                            revision: revision,
                            version: version,
                            complete: (flags & 1) != 0,
                            valid: (flags & 2) != 0,
                            prepared: (flags & 4) != 0,
                            paused: (flags & 8) != 0,
                            persisted: (flags & 16) != 0,
                            granted: (flags & 32) != 0,
                            restored: (flags & 64) != 0,
                            resumed: (flags & 128) != 0
                        });
                }
            }
        }
    }
    let spec = observations::ReplaySpec {
        machine: "AcmeActivation",
        contract: "standalone/acme-activation/AcmeActivation",
        control_label: "duplicate",
        control_field: "selected",
        control_expected: "0",
        control_replacement: "12",
        control_name: "duplicate_changes_selection",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == 9217);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    print("AcmeActivation production replay passed ", count, " observations");
}
