import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import.subject;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "UnixUpstream",
        contract: "proxy/unix-upstream/UnixUpstream",
        control_label: "connect-b-distinct",
        control_field: "reused",
        control_expected: "false",
        control_replacement: "true",
        control_name: "unix_upstream_reused_distinct_socket",
    };
    let data = unix_upstream_subject::trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("unix upstream production replay rows=", rows);
    assert(rows == 8);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
    let substituted = observations::ReplaySpec {
        machine: spec.machine,
        contract: spec.contract,
        control_label: "connect-a-fresh",
        control_field: "active_socket",
        control_expected: "1",
        control_replacement: "2",
        control_name: "unix_upstream_substituted_socket",
    };
    assert(observations::replay_observations(bundle, substituted, data, true) > 0);
}
