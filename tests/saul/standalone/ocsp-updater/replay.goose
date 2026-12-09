import cli from "../../../../cmd/silly-server";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import std;

import.subject;

fn::main() {
    var data: u8[>..] = [];
    updater_subject::trace(data);
    let spec = observations::ReplaySpec {
        machine: "OcspUpdater",
        contract: "standalone/ocsp-updater/OcspUpdater",
        control_label: "disallowed_failure",
        control_field: "clear",
        control_expected: "true",
        control_replacement: "false",
        control_name: "failure_threshold",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let duplicate = observations::ReplaySpec {
        machine: "OcspUpdater",
        contract: "standalone/ocsp-updater/OcspUpdater",
        control_label: "duplicate_completion",
        control_field: "released",
        control_expected: "false",
        control_replacement: "true",
        control_name: "duplicate_completion",
    };
    assert(observations::replay_observations(bundle, duplicate, data, true) > 0);
    assert(count == 15);
    print("OcspUpdater production replay passed ", count, " observations");
}
