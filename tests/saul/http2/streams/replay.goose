import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../../";

import os;
import std;

import.subject;
import.upgrade_subject;

let EXPECTED_OBSERVATIONS = 14;

fn::main() {
    let data = http2_streams_subject::trace();
    let spec = observations::ReplaySpec {
        machine: "Http2Streams",
        contract: "http2/streams/Http2Streams",
        control_label: "first-open",
        control_field: "owner_active",
        control_expected: "1",
        control_replacement: "2",
        control_name: "http2_streams_wrong_active",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let count = observations::replay_observations(bundle, spec, data, false);
    assert(count == EXPECTED_OBSERVATIONS);
    let control_rows = observations::replay_observations(bundle, spec, data, true);
    assert(count > control_rows);
    print("http2 streams production replay observations=", count, " negative controls=1");
    replay_upgrade();
}

fn replay_upgrade() {
    let spec = observations::ReplaySpec {
        machine: "Http2UpgradeLease",
        contract: "http2/streams/Http2Streams",
        control_label: "duplicate-completion",
        control_field: "completions",
        control_expected: "1",
        control_replacement: "2",
        control_name: "http2_upgrade_duplicate_completion",
    };
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let data = http2_upgrade_subject::trace();
    assert(observations::replay_observations(bundle, spec, data, false) == 10);
    assert(observations::replay_observations(bundle, spec, data, true) < 10);
    print("http2 upgrade lease rows=10 negative controls=1");
}
