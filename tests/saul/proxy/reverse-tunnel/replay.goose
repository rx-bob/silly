import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import .subject;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "ReverseTunnel",
        contract: "proxy/reverse-tunnel/ReverseTunnel",
        control_label: "h1-ws-101-switched",
        control_field: "socket_pooled",
        control_expected: "false",
        control_replacement: "true",
        control_name: "reverse_tunnel_consumed_socket_pooled",
    };
    let data = reverse_tunnel_subject::trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("reverse tunnel production replay rows=", rows);
    assert(rows > 0);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}
