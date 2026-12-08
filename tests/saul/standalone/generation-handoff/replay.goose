import cli from "../../../../cmd/silly-server";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import std;

import.channel;
import.subject;

fn::main() {
    var data: u8[>..] = [];
    let failures = [generation_subject::Failure.None, generation_subject::Failure.Prepare,
        generation_subject::Failure.GrantNotSent, generation_subject::Failure.GrantAckLost];
    for previous in[false, true] {
        for failure in failures {
            generation_subject::trace(data, generation_subject::Scenario {
                    previous: previous,
                    failure: failure,
                });
        }
    }
    for failure in[generation_subject::Failure.PauseNotSent, generation_subject::Failure.PauseAckLost,
        generation_subject::Failure.PreviousExited] {
        generation_subject::trace(data, generation_subject::Scenario {
                previous: true,
                failure: failure,
            });
    }
    let spec = observations::ReplaySpec {
        machine: "GenerationHandoff",
        contract: "standalone/generation-handoff/GenerationHandoff",
        control_label: "unready",
        control_field: "candidate_accepts",
        control_expected: "false",
        control_replacement: "true",
        control_name: "unready_candidate_accepts",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    assert(count == 117);
    print("GenerationHandoff production replay passed ", count, " observations");
    replay_channels();
}

fn replay_channels() {
    var data: u8[>..] = [];
    for commands in["FX", "GX", "GPX", "GE", "GPE", "GPPUUPD", "P", "U", "GD", "GPG", "GFPFUD"] {
        generation_channel::trace(data, commands);
    }
    let spec = observations::ReplaySpec {
        machine: "AdmissionChannel",
        contract: "standalone/generation-handoff/GenerationHandoff",
        control_label: "stale_channel",
        control_field: "gate",
        control_expected: "0",
        control_replacement: "1",
        control_name: "foreign_grant_selects_waiter",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    assert(count == 43);
    print("AdmissionChannel production replay passed ", count, " observations");
}
