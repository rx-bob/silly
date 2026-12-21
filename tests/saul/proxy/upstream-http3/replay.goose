import client from "../../../../packages/client";
import h3 from "../../../../packages/client/h3";
import observations from "../../observations";
import quill from "../../../../vendors/quill";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import std;

import .subject;
import client.h3.session_pool;

fn::main() {
    let spec = observations::ReplaySpec {
        machine: "UpstreamHttp3",
        contract: "proxy/upstream-http3/UpstreamHttp3",
        control_label: "idle-expired-new",
        control_field: "last_session_reused",
        control_expected: "false",
        control_replacement: "true",
        control_name: "upstream_http3_expired_session_reused",
    };
    var fault: const u8[:] = "none";
    let argv = args();
    if argv.len > 1 {
        fault = argv[1];
    }
    let data = upstream_http3_subject::trace(fault);
    let bundle = observations::open_bundle(spec);
    defer saul::bundle_free(bundle);
    let rows = observations::replay_observations(bundle, spec, data, false);
    print("upstream http3 production replay rows=", rows);
    assert(rows == 19);
    assert(observations::replay_observations(bundle, spec, data, true) > 0);
}
