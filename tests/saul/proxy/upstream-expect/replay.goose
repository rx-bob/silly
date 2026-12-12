import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import .subject;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "UpstreamExpect",
        contract: "proxy/upstream-expect/UpstreamExpect",
        control_label: "early-413-reject",
        control_field: "h1_socket_pooled",
        control_expected: "false",
        control_replacement: "true",
        control_name: "upstream_expect_aborted_h1_socket_reused",
    };
    let data = upstream_expect_subject::trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("upstream expect production replay rows=", rows);
    assert(rows == 15);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}
