import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import .subject;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "UpstreamTls",
        contract: "proxy/upstream-tls/UpstreamTls",
        control_label: "o2-ttl-equality-expires",
        control_field: "last_resumed",
        control_expected: "false",
        control_replacement: "true",
        control_name: "upstream_tls_expired_session_resumed",
    };
    let data = upstream_tls_subject::trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("upstream tls production replay rows=", rows);
    assert(rows == 12);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}
