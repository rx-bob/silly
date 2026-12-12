import client from "../../../../packages/client";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import .subject;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "UpstreamHttp2",
        contract: "proxy/upstream-http2/UpstreamHttp2",
        control_label: "idle-expired-new",
        control_field: "last_session_reused",
        control_expected: "false",
        control_replacement: "true",
        control_name: "upstream_http2_expired_session_reused",
    };
    let data = upstream_http2_subject::trace();
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("upstream http2 production replay rows=", rows);
    assert(rows == 16);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}
